"""Full Auto: tự động chặn IP nguồn của kẻ tấn công khi phát hiện dò quét / dò mật khẩu.

Chỉ chạy khi:
  1. Chế độ phản ứng toàn cục là Full Auto (setting ``auto_response_enabled`` = bật), VÀ
  2. Có một Response Policy đang kích hoạt với ``action_type`` là block_ip phủ khoảng điểm của sự cố.

Chặn **có bằng chứng**: chỉ chặn đúng (các) IP mà Detection Engine đã quy cho sự cố
(``access_control.suggestions``), bỏ qua IP được bảo vệ (gateway, Manager, dải
``LARP_PROTECTED_CIDRS``, IP của chính Agent). IP chặn tự động được đặt hạn
``expires_at`` để scheduler tự gỡ sau khi hết TTL (auto-rollback).

Luồng này **không đụng tới máy nạn nhân** (không cô lập Agent), chỉ chặn IP kẻ tấn công
ở tường lửa của máy nạn nhân nên hacker không dò tiếp được. Máy quan trọng (critical asset)
không bị ảnh hưởng vì ta chặn IP ngoài, không cô lập máy.
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any, Dict, List, Optional

from fastapi import HTTPException

from app.models.incident import Incident
from app.repositories.response_policy_repository import ResponsePolicyRepository
from app.services.common.setting_service import SettingService
from app.services.response import access_control

logger = logging.getLogger(__name__)

# Các phân loại mà việc chặn IP nguồn (remote) sẽ chặn đứng hoạt động tấn công.
SOURCE_BLOCK_CLASSIFICATIONS = {
    "authentication_brute_force",
    "brute_force_success",
    "network_service_scanning",
}
# action_type của policy được coi là "chặn IP nguồn".
BLOCK_IP_ACTIONS = {"block_ip", "block_source_ip"}
# TTL mặc định nếu policy không khai báo auto_rollback_seconds (30 phút).
DEFAULT_TTL_SECONDS = 1800


def _full_auto_enabled(setting: Any) -> bool:
    """Giải mã cờ auto_response_enabled giống policy_engine_service (dict hoặc giá trị thô)."""
    if isinstance(setting, dict):
        return bool(setting.get("value", setting.get("data", False)))
    if setting is not None:
        return bool(setting)
    return False


def _is_source_attack(incident: Incident) -> Optional[str]:
    """Trả về classification nếu sự cố thuộc loại chặn-IP-nguồn, ngược lại None.

    Chuỗi tấn công web (chain.source_ips) cũng được coi là tấn công có IP nguồn rõ ràng.
    """
    evidence = incident.detection_evidence or {}
    behavior = evidence.get("behavior") or {}
    classification = behavior.get("classification")
    if classification in SOURCE_BLOCK_CLASSIFICATIONS:
        return classification
    chain = evidence.get("chain") or {}
    if chain.get("source_ips"):
        return classification or "web_compromise_chain"
    return None


async def auto_block_source(
    session,
    incident: Incident,
    score: float,
    group_ids: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Khi Full Auto bật và có policy block_ip khớp, tự chặn IP nguồn của sự cố.

    Trả về danh sách {ip, status, reason} đã xử lý (để ghi log / telemetry).
    Mọi lỗi của một IP không chặn được việc xử lý các IP còn lại, và không được
    làm hỏng luồng tạo sự cố (bên gọi đã bọc try/except, nhưng ở đây cũng chịu lỗi từng IP).
    """
    classification = _is_source_attack(incident)
    if classification is None:
        return []

    # 1. Full Auto?
    setting = await SettingService(session).get_setting("auto_response_enabled", default=False)
    if not _full_auto_enabled(setting):
        return []

    # 2. Có policy block_ip đang kích hoạt phủ khoảng điểm này không?
    policies = await ResponsePolicyRepository(session).find_matching_policies(score, group_ids or [])
    policy = next((p for p in policies if p.action_type in BLOCK_IP_ACTIONS), None)
    if policy is None:
        return []
    ttl = int(policy.auto_rollback_seconds or DEFAULT_TTL_SECONDS)

    processed: List[Dict[str, Any]] = []
    for cand in await access_control.suggestions(session, incident):
        ip = cand.get("ip")
        if not ip:
            continue
        if not cand.get("allowed"):
            logger.info(
                "[FULL AUTO] Bỏ qua IP được bảo vệ %s cho sự cố %s: %s",
                ip, incident.id, cand.get("protected_reason"),
            )
            processed.append({"ip": ip, "status": "skipped_protected",
                              "reason": cand.get("protected_reason")})
            continue
        try:
            reason = (
                f"Full Auto · policy '{policy.name}': tự động chặn nguồn "
                f"{classification} (điểm {score:g})."
            )
            block = await access_control.request_block(
                session,
                incident.agent_id,
                ip,
                incident.id,
                reason=reason,
                actor="policy_engine",
                evidence={
                    "auto": True,
                    "policy_id": policy.id,
                    "policy_name": policy.name,
                    "classification": classification,
                    "basis": cand.get("basis") or [],
                    "evidence_ids": cand.get("evidence_ids") or [],
                },
            )
            # Đặt hạn tự gỡ (scheduler sẽ quét expires_at để bỏ chặn).
            if block.expires_at is None:
                block.expires_at = access_control.now() + timedelta(seconds=ttl)
                await session.flush()
            # Full Auto = người vận hành đã uỷ quyền trước → tự phê duyệt nếu Agent online.
            status = block.status
            if block.status == "PENDING_APPROVAL":
                if access_control.online(incident.agent_id):
                    block = await access_control.approve_block(session, block.id, actor="policy_engine")
                    status = block.status
                else:
                    status = "pending_agent_offline"
            processed.append({"ip": ip, "status": status, "block_id": block.id})
            logger.warning(
                "[FULL AUTO] Chặn IP %s (sự cố %s, policy '%s', TTL %ss) → %s",
                ip, incident.id, policy.name, ttl, status,
            )
            try:
                from app.websocket.dashboard_connection_manager import dashboard_manager
                await dashboard_manager.broadcast({
                    "type": "POLICY_TRIGGERED",
                    "payload": {
                        "policy_id": policy.id,
                        "policy_name": policy.name,
                        "agent_id": incident.agent_id,
                        "incident_id": incident.id,
                        "action_type": policy.action_type,
                        "target_ip": ip,
                        "block_id": block.id,
                        "status": status,
                        "risk_score": score,
                        "triggered_at": access_control.now().isoformat(),
                    },
                })
            except Exception:
                pass
        except HTTPException as exc:
            logger.info("[FULL AUTO] Không chặn được IP %s cho sự cố %s: %s",
                        ip, incident.id, exc.detail)
            processed.append({"ip": ip, "status": "error", "reason": str(exc.detail)})
        except Exception:  # noqa: BLE001 - từng IP lỗi không được làm hỏng cả luồng
            logger.exception("[FULL AUTO] Lỗi khi chặn IP %s cho sự cố %s", ip, incident.id)
            processed.append({"ip": ip, "status": "error", "reason": "internal"})
    return processed
