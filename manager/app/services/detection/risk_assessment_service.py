import uuid
import logging
from datetime import datetime
from typing import Dict, Any, Tuple, Union, Optional
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.risk_score import RiskScoreRecord
from app.schemas.risk import RiskAssessmentDTO
from app.repositories.risk_score_repository import RiskScoreRepository
from app.repositories.agent_repository import AgentRepository
from app.services.common.whitelist_service import WhitelistService
from app.services.common.notification_service import NotificationService
from app.services.common.network_allowlist_service import NetworkAllowlistService
from app.services.detection.threat_intelligence_service import ThreatIntelligenceService
from app.services.incident.incident_service import IncidentService
from app.services.common.setting_service import SettingService
from app.services.detection.detection_rule_service import DetectionRuleService
from app.services.detection.network_shell import RULE_ID as NETWORK_SHELL_RULE_ID, connection_key, detect_network_shell
from app.services.detection.risk_rules import create_default_registry, RiskRuleRegistry
from app.services.common.agent_protection import is_agent_process
from app.services.common.asset_criticality import get_effective_criticality

logger = logging.getLogger(__name__)

# Whitelist patterns - KHÔNG BAO GIỜ flag các process này
AGENT_WHITELIST = {
    # LARP agent itself
    "win_agent_minimal.py",
    "win_agent_minimal.exe",
    "larp_agent.exe",
    "win_agent_service.py",
    "watchdog.py",
    "agent.py",
    # Agent's legitimate children
    "cmd.exe /c netsh advfirewall",
    "cmd.exe /c taskkill",
    "powershell -Command Get-NetTCPConnection",
}


# ===== EMA (Exponential Moving Average) =====
EMA_ALPHA = 0.35             # Hệ số làm mượt
DEBOUNCE_MIN_CYCLES = 2      # Số chu kỳ liên tiếp tối thiểu
DEBOUNCE_PENALTY = 0.3       # Hệ số phạt nếu chưa đủ chu kỳ
CRITICAL_BYPASS_THRESHOLD = 85.0  # Ngưỡng bypass EMA cho critical attacks

# ===== Anomaly Category Cap =====
ANOMALY_RULES = {
    "ml_behavioral_anomaly",
    "cpu_spike",
    "ram_spike",
    "disk_spike",
    "network_volume_spike",
}
IOC_RULES = {
    "yara_match",
    NETWORK_SHELL_RULE_ID,
    "suspicious_process",
    "credential_dumping",
    "threat_intel_match",
    "http_beaconing",
    "dns_tunneling",
    "web_attack",
}
ANOMALY_CAP = 35.0


def compute_ema(
    current: float,
    previous: Optional[float],
    alpha: float = EMA_ALPHA,
    bypass_threshold: float = CRITICAL_BYPASS_THRESHOLD,
) -> float:
    """Tính EMA cho risk score.

    Args:
        current: Điểm raw vừa tính.
        previous: Điểm smoothed của chu kỳ trước (None nếu lần đầu).
        alpha: Hệ số làm mượt (0.35 = cân bằng giữa phản ứng và mượt).
        bypass_threshold: Ngưỡng bypass EMA (mặc định 85.0). Nếu raw_score >= bypass_threshold,
                          bỏ qua EMA để phản ứng tức thời với tấn công nghiêm trọng.

    Returns:
        Điểm đã làm mượt (hoặc raw score nếu >= bypass_threshold).
    """
    if current >= bypass_threshold:
        return round(float(current), 2)
    if previous is None or not isinstance(previous, (int, float)):
        return round(float(current), 2)
    return round(alpha * current + (1 - alpha) * previous, 2)


def apply_debounce(
    raw_score: float,
    consecutive_hits: int,
    min_cycles: int = DEBOUNCE_MIN_CYCLES,
    penalty: float = DEBOUNCE_PENALTY,
) -> float:
    """Giảm điểm nếu rule chưa kích hoạt đủ số chu kỳ liên tiếp."""
    if consecutive_hits >= min_cycles:
        return raw_score
    return round(raw_score * penalty, 2)


def apply_category_cap(factors: Dict[str, Any]) -> float:
    """Tính tổng điểm sau khi áp dụng cap cho nhóm anomaly.

    - Nếu có bất kỳ IOC rule nào kích hoạt → KHÔNG cap.
    - Nếu chỉ có anomaly rules → cap tổng anomaly ở 35.
    """
    numeric_scores = {
        k: float(v) for k, v in factors.items()
        if k != "total_score" and isinstance(v, (int, float))
    }
    has_ioc = any(rule in numeric_scores and numeric_scores[rule] > 0 for rule in IOC_RULES)

    if has_ioc:
        return round(sum(numeric_scores.values()), 2)

    anomaly_sum = sum(v for k, v in numeric_scores.items() if k in ANOMALY_RULES)
    other_sum = sum(v for k, v in numeric_scores.items() if k not in ANOMALY_RULES)

    capped_anomaly = min(anomaly_sum, ANOMALY_CAP)
    return round(other_sum + capped_anomaly, 2)


class RiskAssessmentService:
    """
    Intelligent dynamic risk assessment service using Registry Pattern and Strategy Pattern.
    Evaluates composite telemetry risk scores across 13 security risk rules, whitelist rules,
    applies EMA smoothing and debounce, and executes automated network isolation, incident creation, and notifications.
    """

    # In-memory debounce counter across cycles: {agent_id: {rule_id: consecutive_count}}
    _rule_hit_counter: Dict[str, Dict[str, int]] = {}

    @classmethod
    def cleanup_agent(cls, agent_id: str) -> None:
        """Cleanup debounce counters when an agent disconnects."""
        cls._rule_hit_counter.pop(agent_id, None)

    def __init__(self, session: AsyncSession, registry: Optional[RiskRuleRegistry] = None):
        self.session = session
        self.risk_repo = RiskScoreRepository(session)
        self.agent_repo = AgentRepository(session)
        self.whitelist_service = WhitelistService(session)
        self.network_allowlist_service = NetworkAllowlistService(session)
        self.notification_service = NotificationService(session)
        self.threat_intel_service = ThreatIntelligenceService(session)
        self.setting_service = SettingService(session)
        self.detection_rule_service = DetectionRuleService(session)
        self.registry = registry if registry is not None else create_default_registry()

    def _is_agent_process(self, process: Union[dict, Any]) -> bool:
        """Check if process is LARP agent or its legitimate child."""
        return is_agent_process(process)

    async def _apply_network_allowlist(
        self, agent_id: str, rule_id: str, rule_score: float, reason: str, context: Dict[str, Any],
    ) -> Tuple[float, str]:
        """Loại khỏi điểm của luật những quan sát đến từ một nguồn mạng đang được allowlist.

        Chỉ áp dụng cho luật có IP nguồn (có mục trong context["behavior_findings"]); các luật
        khác đi qua không đổi. Không bao giờ bỏ qua khi IP nằm trong Threat Intel/IOC cục bộ.
        Allowlist chỉ áp cho điểm rủi ro/cảnh báo ở đây — không chạm tới lệnh người dùng chủ động gửi.
        """
        findings = context.get("behavior_findings", {}).get(rule_id)
        if not findings:
            return rule_score, reason
        original_max = findings[0][0]
        kept = []
        dropped = 0
        decision_cache: Dict[str, bool] = {}
        for score, evidence in findings:
            src_ip = evidence.get("source_ip")
            if not src_ip or src_ip == "unknown":
                kept.append((score, evidence))
                continue
            skip = decision_cache.get(src_ip)
            if skip is None:
                # Fail-open: a lookup error in the allowlist subsystem must never suppress a real
                # detection, so any exception here is treated as "not allowlisted".
                skip = False
                try:
                    if not await self.network_allowlist_service.is_known_threat_ip(src_ip):
                        match = await self.network_allowlist_service.match(
                            agent_id=agent_id, rule_id=rule_id, src_ip=src_ip
                        )
                        skip = match is not None
                        if skip:
                            await self.network_allowlist_service.record_hit(
                                match.id, agent_id=agent_id, rule_id=rule_id, src_ip=src_ip, would_be_score=score,
                            )
                except Exception:
                    logger.exception(
                        f"Network allowlist lookup failed for rule '{rule_id}' / IP '{src_ip}'; treating as not allowlisted"
                    )
                    skip = False
                decision_cache[src_ip] = skip
            if skip:
                dropped += 1
            else:
                kept.append((score, evidence))
        if dropped == 0:
            return rule_score, reason
        context["behavior_findings"][rule_id] = kept
        logger.info(f"[NETWORK ALLOWLIST] Agent {agent_id} rule {rule_id}: {dropped} source(s) bỏ qua theo allowlist")
        if not kept:
            return 0.0, ""
        new_max = kept[0][0]
        adjusted = round(rule_score * (new_max / original_max), 2) if original_max else 0.0
        return adjusted, f"{reason} (đã bỏ qua {dropped} nguồn theo allowlist mạng)"

    async def evaluate(
        self, agent_id: str, data: Union[RiskAssessmentDTO, Dict[str, Any]],
        *, auth_history_before: Optional[datetime] = None,
        flow_observations=(),
        trusted_web=False,
        detection_findings=None,
    ) -> Tuple[float, Dict[str, Any]]:
        """
        Evaluate composite risk score (0 - 100) using dynamic rules in RiskRuleRegistry,
        applying debounce to anomaly rules and category capping.
        """
        # Convert incoming data to standard telemetry dict
        if isinstance(data, RiskAssessmentDTO):
            telemetry = data.model_dump()
        elif isinstance(data, dict):
            try:
                dto = RiskAssessmentDTO.model_validate(data)
                telemetry = dto.model_dump()
            except Exception:
                telemetry = data
        else:
            telemetry = getattr(data, "__dict__", {})

        # Whitelist filtering: Filter out LARP agent processes and legitimate children
        # so detection rules (e.g. process_chain, living_off_land, suspicious_process)
        # never falsely flag the agent or its child commands
        raw_process_list = telemetry.get("process_list", [])
        if raw_process_list:
            telemetry["process_list"] = [
                p for p in raw_process_list if not self._is_agent_process(p)
            ]

        # Log telemetry trước khi evaluate
        logger.info(f"[EVALUATE] Agent {agent_id} - CPU: {telemetry.get('cpu_usage')}, "
                    f"RAM: {telemetry.get('ram_usage')}, "
                    f"processes: {len(telemetry.get('process_list', []))} (filtered), "
                    f"file_changes: {telemetry.get('file_changes_count', 0)}")

        # Try to sync rule configurations from database
        try:
            await self.detection_rule_service.sync_registry(self.registry)
        except Exception as e:
            logger.debug(f"Risk rule DB sync skipped/failed: {e}")

        shell_evidence = [(event, evidence) for event in telemetry.get("network_connections", [])
                          if (evidence := detect_network_shell(event))]
        context = {
            "shell_connections": {connection_key(event) for event, _ in shell_evidence},
            "threat_intel_service": self.threat_intel_service,
            "whitelist_service": self.whitelist_service,
            "setting_service": self.setting_service,
            "session": self.session,
            "agent_id": agent_id,
            "auth_history_before": auth_history_before,
            "flow_observations": flow_observations,
        }

        rule_scores: Dict[str, float] = {}
        factors: Dict[str, Any] = {}
        rule_breakdown: List[Dict[str, Any]] = []
        self._last_rule_breakdown = rule_breakdown
        agent_counters = self._rule_hit_counter.setdefault(agent_id, {})

        # Evaluate each enabled rule in registry
        for rule in self.registry.get_enabled_rules():
            try:
                rule_score, reason = await rule.evaluate(telemetry, context)
                if rule_score > 0:
                    rule_score, reason = await self._apply_network_allowlist(
                        agent_id, rule.rule_id, rule_score, reason, context
                    )
                weight = float(getattr(rule, "weight", 1.0))
                if rule_score > 0:
                    # Apply debounce if rule belongs to anomaly/behavioral category
                    if rule.rule_id in ANOMALY_RULES:
                        agent_counters[rule.rule_id] = agent_counters.get(rule.rule_id, 0) + 1
                        debounced_score = apply_debounce(rule_score, agent_counters[rule.rule_id])
                    else:
                        debounced_score = rule_score

                    weighted_score = max(0.0, debounced_score * weight)
                    if rule.rule_id == "c2_communication":
                        weighted_score = min(weighted_score, 20.0)
                    if rule.rule_id == "network_connection":
                        limit = 10.0 + context.get("network_threat_intel_points", 0.0)
                        weighted_score = min(weighted_score, limit)
                    rule_scores[rule.rule_id] = weighted_score
                    factors[rule.rule_id] = reason
                    rule_ev_ids: List[str] = []
                    for _, ev in context.get("behavior_findings", {}).get(rule.rule_id, ()):
                        for eid in (ev.get("source_event_ids") or []):
                            if eid and eid not in rule_ev_ids:
                                rule_ev_ids.append(str(eid))
                        if ev.get("evidence_id") and str(ev["evidence_id"]) not in rule_ev_ids:
                            rule_ev_ids.append(str(ev["evidence_id"]))
                    rule_breakdown.append({
                        "rule_id": rule.rule_id,
                        "matched": True,
                        "raw_score": round(float(rule_score), 2),
                        "debounced_score": round(float(debounced_score), 2),
                        "weight": round(weight, 4),
                        "weighted_contribution": round(float(weighted_score), 2),
                        "evidence_ids": rule_ev_ids[:15],
                        "reason": str(reason or ""),
                    })
                    can_publish = (
                        (rule.rule_id == "brute_force" and auth_history_before is not None)
                        or (rule.rule_id == "web_attack" and trusted_web)
                        or rule.rule_id == "network_service_scanning"
                    )
                    if detection_findings is not None and can_publish:
                        for points, evidence in context.get("behavior_findings", {}).get(rule.rule_id, ()):
                            if evidence.get("source_event_ids"):
                                multiplier = rule.base_score / 30.0 if rule.rule_id == "brute_force" else 1.0
                                detection_findings.append((rule.rule_id, min(100.0, points * multiplier * rule.weight), evidence))
                    logger.info(f"[EVALUATE] Agent {agent_id} - Rule {rule.rule_id}: raw={rule_score}, debounced={debounced_score}, weighted={weighted_score}")
                else:
                    agent_counters.pop(rule.rule_id, None)
                    rule_breakdown.append({
                        "rule_id": rule.rule_id,
                        "matched": False,
                        "raw_score": 0.0,
                        "debounced_score": 0.0,
                        "weight": round(weight, 4),
                        "weighted_contribution": 0.0,
                        "evidence_ids": [],
                        "reason": "",
                    })
            except Exception as exc:
                logger.error(f"Error evaluating rule '{rule.rule_id}' for agent {agent_id}: {exc}", exc_info=True)

        if shell_evidence:
            best = max((evidence for _, evidence in shell_evidence), key=lambda item: item["risk_score"])
            rule_scores[NETWORK_SHELL_RULE_ID] = best["risk_score"]
            factors[NETWORK_SHELL_RULE_ID] = best["classification"]
            rule_breakdown.append({
                "rule_id": NETWORK_SHELL_RULE_ID,
                "matched": True,
                "raw_score": round(float(best["risk_score"]), 2),
                "debounced_score": round(float(best["risk_score"]), 2),
                "weight": 1.0,
                "weighted_contribution": round(float(best["risk_score"]), 2),
                "evidence_ids": [str(best["evidence_id"])] if best.get("evidence_id") else [],
                "reason": str(best.get("classification") or ""),
            })

        self._matched_processes = context.get("matched_processes", {})
        self._last_rule_breakdown = rule_breakdown
        final_score = min(100.0, apply_category_cap(rule_scores))
        if rule_scores:
            factors["_scores"] = {rule_id: round(score, 2) for rule_id, score in rule_scores.items()}
        factors["total_score"] = final_score
        logger.info(f"[EVALUATE] Agent {agent_id} - Final score: {final_score}")
        return final_score, factors

    async def determine_action(self, score: float) -> str:
        """
        Determine action strategy based on dynamic system risk thresholds:
        - < log: log
        - log - alert_with_buttons: alert
        - alert_with_buttons - auto_isolate: alert_with_buttons
        - >= auto_isolate: auto_isolate
        """
        thresholds = await self.setting_service.get_risk_thresholds()
        auto_isolate_th = thresholds.get("auto_isolate", 80.0)
        buttons_th = thresholds.get("alert_with_buttons", 60.0)
        alert_th = thresholds.get("alert", 30.0)

        if score >= auto_isolate_th:
            return "auto_isolate"
        elif score >= buttons_th:
            return "alert_with_buttons"
        elif score >= alert_th:
            return "alert"
        return "log"

    async def _chain_owner(self, agent_id: str, factors: Dict[str, Any]):
        """Open web compromise chain incident that contains every process behind the process_chain factor."""
        matched = (getattr(self, "_matched_processes", None) or {}).get("process_chain") or []
        if "process_chain" not in factors or not matched or any(m is None or m[0] is None for m in matched):
            return None
        from sqlalchemy import select
        from app.models.incident import Incident, IncidentStatus
        from app.services.detection.web_compromise import RULE_ID as CHAIN_RULE_ID
        if not isinstance(self.session, AsyncSession):
            return None
        rows = (await self.session.scalars(select(Incident).where(
            Incident.agent_id == agent_id,
            Incident.status.in_([IncidentStatus.OPEN, IncidentStatus.INVESTIGATING, IncidentStatus.CONTAINED]),
        ).order_by(Incident.created_at.desc()).limit(50))).all()
        for incident in rows:
            evidence = incident.detection_evidence or {}
            if evidence.get("rule_id") != CHAIN_RULE_ID:
                continue
            known = [(p.get("pid"), p.get("process_start_time")) for p in (evidence.get("chain") or {}).get("process_tree") or []]

            def covered(pid, start):
                return any(pid == kp and (start is None or ks is None or abs(float(start) - float(ks)) <= 2.0)
                           for kp, ks in known)
            if all(covered(pid, start) for pid, start in matched):
                return incident
        return None

    async def process_risk(
        self,
        agent_id: str,
        data: Union[RiskAssessmentDTO, Dict[str, Any]],
        *,
        auth_history_before: Optional[datetime] = None,
        flow_observations=(),
        trusted_web=False,
    ) -> RiskScoreRecord:
        """
        Process assessment, calculate raw + smoothed score via EMA, store record, check whitelist,
        and execute auto-isolation, incident creation, & alert based on smoothed score.
        """
        findings = []
        raw_score, factors = await self.evaluate(
            agent_id, data, auth_history_before=auth_history_before,
            flow_observations=flow_observations, trusted_web=trusted_web, detection_findings=findings,
        )

        # 2. Lấy smoothed_score gần nhất từ DB (hỗ trợ cả mock trong unit test)
        latest = None
        if hasattr(self.risk_repo, "get_latest_by_agent"):
            try:
                import inspect
                call_res = self.risk_repo.get_latest_by_agent(agent_id, limit=1)
                if inspect.isawaitable(call_res):
                    latest = await call_res
                elif isinstance(call_res, list):
                    latest = call_res
            except Exception as e:
                logger.debug(f"Could not fetch previous risk record: {e}")

        prev_record = latest[0] if (latest and isinstance(latest, list)) else latest
        prev_smoothed = getattr(prev_record, "smoothed_score", None) if prev_record else None
        if (prev_smoothed is None or not isinstance(prev_smoothed, (int, float))) and prev_record:
            prev_smoothed = getattr(prev_record, "score", None)
        if not isinstance(prev_smoothed, (int, float)):
            prev_smoothed = None

        # 3. Áp dụng EMA (BYPASS SMOOTHING cho critical attacks hoặc security rules matched)
        has_security_attack = any(
            k in factors and factors[k]
            for k in factors.keys()
            if k not in ANOMALY_RULES and k not in {"total_score", "_scores"}
        )

        # 3b. Mức quan trọng của máy (Feature A): R_adj = min(100, Rₜ × hệ_số), áp dụng TRƯỚC EMA.
        # Hệ số < 1 không được hạ một tấn công thật (có IOC, Rₜ ≥ 85, hoặc đã đủ điều kiện bypass
        # EMA phía dưới) — hệ số > 1 luôn áp dụng.
        criticality_level, criticality_multiplier, criticality_source = await get_effective_criticality(
            self.session, agent_id
        )
        has_ioc_signal = any(factors.get(rule) for rule in IOC_RULES)
        security_bypass_eligible = raw_score >= CRITICAL_BYPASS_THRESHOLD or (has_security_attack and raw_score >= 50.0)
        unsafe_to_discount = has_ioc_signal or raw_score >= 85.0 or security_bypass_eligible
        effective_multiplier = (
            criticality_multiplier if (criticality_multiplier >= 1.0 or not unsafe_to_discount) else 1.0
        )
        adjusted_score = round(min(100.0, raw_score * effective_multiplier), 2)
        factors["criticality"] = {
            "level": criticality_level, "multiplier": criticality_multiplier,
            "effective_multiplier": effective_multiplier, "source": criticality_source,
            "raw_score": round(float(raw_score), 2), "adjusted_score": adjusted_score,
        }

        if adjusted_score >= CRITICAL_BYPASS_THRESHOLD or (has_security_attack and adjusted_score >= 50.0):
            smoothed = round(float(adjusted_score), 2)
            logger.info(
                f"[SECURITY ATTACK BYPASS] Agent {agent_id} raw={raw_score} adjusted={adjusted_score} "
                f"(security rule matched: {has_security_attack}), skip EMA"
            )
        else:
            smoothed = compute_ema(adjusted_score, prev_smoothed)

        # 4. Lưu cả raw + smoothed + factors
        record = RiskScoreRecord(
            id=f"risk_{uuid.uuid4().hex[:12]}",
            agent_id=agent_id,
            score=raw_score,
            smoothed_score=smoothed,
            factors=factors
        )
        if hasattr(self.risk_repo, "add"):
            import inspect
            res_add = self.risk_repo.add(record)
            if inspect.isawaitable(res_add):
                await res_add

        if auth_history_before is not None and not factors.get("brute_force"):
            return record

        # 5. Phản ứng tự động dựa trên smoothed score
        action = await self.determine_action(smoothed)

        agent = await self.agent_repo.get(agent_id)
        if not agent:
            logger.warning(f"Risk processed for non-existent agent '{agent_id}'.")
            return record

        # Check whitelist before taking aggressive actions
        is_whitelisted = False
        processes = data.process_list if isinstance(data, RiskAssessmentDTO) else data.get("process_list", [])
        for proc in processes:
            pname = proc.get("name") if isinstance(proc, dict) else getattr(proc, "name", None)
            ppath = proc.get("path") if isinstance(proc, dict) else getattr(proc, "path", None)
            if await self.whitelist_service.is_whitelisted(agent_id=agent_id, process_name=pname, path=ppath):
                is_whitelisted = True
                break

        if is_whitelisted:
            logger.info(f"Agent '{agent_id}' process matched Whitelist. Auto-isolation suppressed.")
            return record

        # Fetch thresholds
        thresholds = await self.setting_service.get_risk_thresholds()
        incident_creation_th = thresholds.get("incident_creation_threshold", 50.0)
        security_attack_bypass = bool(adjusted_score >= CRITICAL_BYPASS_THRESHOLD or (has_security_attack and adjusted_score >= 50.0))
        ema_applied = not security_attack_bypass and prev_smoothed is not None
        risk_snapshot: Dict[str, Any] = {
            "source": "risk_assessment_service",
            "raw_score": round(float(raw_score), 2),
            "adjusted_score": adjusted_score,
            "criticality": factors["criticality"],
            "smoothed_score": round(float(smoothed), 2),
            "previous_smoothed": round(float(prev_smoothed), 2) if prev_smoothed is not None else None,
            "ema_applied": ema_applied,
            "security_attack_bypass": security_attack_bypass,
            "has_security_attack": bool(has_security_attack),
            "thresholds": {
                "alert": float(thresholds.get("alert", 30.0)),
                "incident_creation_threshold": float(incident_creation_th),
                "critical_bypass_threshold": float(CRITICAL_BYPASS_THRESHOLD),
                "severity_high": 70.0,
                "severity_critical": 85.0,
            },
            "rule_breakdown": list(getattr(self, "_last_rule_breakdown", []) or []),
        }
        self._last_risk_snapshot = risk_snapshot
        # The Rule Engine owns incidents for correlated socket sessions.
        incident_score = smoothed
        if NETWORK_SHELL_RULE_ID in factors:
            other_scores = {key: value for key, value in factors.get("_scores", {}).items()
                            if key != NETWORK_SHELL_RULE_ID}
            incident_score = min(100.0, apply_category_cap(other_scores))
        if findings:
            incident_service = IncidentService(self.session)
            for key, score, evidence in findings:
                if score < incident_creation_th:
                    continue
                reason = f"{evidence['classification']} from {evidence.get('source_ip') or 'multiple sources'}"
                if evidence["evidence_type"] == "authentication":
                    reason += f" with {evidence['failed_attempts']} recorded failures"
                finding_snapshot = {
                    **risk_snapshot,
                    "raw_score": round(float(score), 2),
                    "smoothed_score": round(float(score), 2),
                    "ema_applied": False,
                }
                incident = await incident_service.create_from_risk(
                    agent_id, score,
                    {key: reason, "_scores": {key: score}, "total_score": score},
                    behavior=evidence,
                    risk_snapshot=finding_snapshot,
                )
                if getattr(record, "incident", None) is None:
                    record.incident = incident
        # raw_score > 0: a cycle in which no rule matched has nothing to investigate. Its smoothed score is only
        # what is left of an earlier cycle's score (0.35 × 0 + 0.65 × previous), so it must not open an incident.
        elif (auth_history_before is None and raw_score > 0 and incident_score >= incident_creation_th
              and (not trusted_web or raw_score >= incident_creation_th)):
            incident_service = IncidentService(self.session)
            incident_factors = {key: value for key, value in factors.items() if key != NETWORK_SHELL_RULE_ID}
            if NETWORK_SHELL_RULE_ID in factors:
                incident_factors = {**incident_factors, "_scores": other_scores, "total_score": incident_score}
            owner = await self._chain_owner(agent_id, factors)
            if owner is not None:
                # The web compromise chain already explains these processes: the same activity must not open a
                # second, less informed incident. What is left of the score decides on its own.
                remaining = {key: value for key, value in (incident_factors.get("_scores") or {}).items()
                             if key != "process_chain"}
                incident_score = min(100.0, apply_category_cap(remaining)) if remaining else 0.0
                incident_factors = {**{k: v for k, v in incident_factors.items() if k != "process_chain"},
                                    "_scores": remaining, "total_score": incident_score}
                record.incident = owner
                logger.info("Process chain factor for agent %s attributed to chain incident %s; remaining score %.1f",
                            agent_id, owner.id, incident_score)
            if incident_score >= incident_creation_th:
                record.incident = await incident_service.create_from_risk(
                    agent_id, incident_score, incident_factors, risk_snapshot=risk_snapshot
                )

        # Telemetry records proposed policy actions in dry-run mode.
        if action != "log":
            try:
                from app.services.response.policy_engine_service import PolicyEngineService
                await PolicyEngineService(self.session).evaluate_and_execute(
                    agent_id=agent_id, risk_score=smoothed, context=factors, dry_run=True,
                    incident_id=record.incident.id if getattr(record, "incident", None) else None,
                )
            except Exception:
                logger.exception("Could not evaluate response policy for agent %s", agent_id)

        # Full Auto: tự chặn IP nguồn của kẻ tấn công (dò quét / dò mật khẩu / chuỗi web).
        # Chỉ chạy khi có sự cố, Full Auto bật và có policy block_ip khớp (kiểm tra bên trong).
        incident = getattr(record, "incident", None)
        if incident is not None:
            try:
                from app.services.response.auto_containment import auto_block_source
                await auto_block_source(self.session, incident, float(incident.risk_score or incident_score))
            except Exception:
                logger.exception("Auto-containment (block source IP) failed for agent %s", agent_id)

        if action == "alert" and (prev_smoothed is None or prev_smoothed < thresholds.get("alert", 30.0)):
            await self.notification_service.send_alert(f"Risk alert for Agent {agent_id}: {smoothed}/100")

        await self.session.flush()
        return record
