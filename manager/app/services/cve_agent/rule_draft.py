"""Conversational Sigma DRAFT builder for the CVE agent (PHẦN 5).

Flow: the agent paraphrases the user's Vietnamese intent and asks "đúng chưa?"; only on confirm does it emit a
DRAFT Sigma rule (YAML), refinable over several turns. The draft carries evidence links (CVE/advisory) attached
BY CODE from the chat's tool results — never invented. It is a DRAFT ONLY: this module never writes to
detection_rules, never to policies, never enables anything. State is carried by the client (stateless server).

Reuses the production drafting pipeline (rule_assistant.extract_grounded -> compile_rule) so the draft is
engine-valid Sigma that Agent B (PHẦN 6) can validate.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import yaml

from app.services.ai import rule_assistant as RA
from app.services.cve_agent import tools as T

logger = logging.getLogger("larp.cve_agent.rule_draft")


def _clean_citations(citations: Any) -> List[str]:
    """Keep only links to allowlisted advisory hosts / NVD CVE detail pages — a model cannot slip a bare URL in."""
    hosts = T.advisory_hosts()
    out: List[str] = []
    for url in citations or []:
        url = str(url)
        parts = urlsplit(url)
        if parts.scheme == "https" and (parts.hostname or "").lower().rstrip(".") in hosts and url not in out:
            out.append(url)
    return out[:10]


def _paraphrase(intent: Dict[str, Any]) -> str:
    plat = intent.get("platform") or "linux"
    bits: List[str] = [f"luật trên nền tảng {plat}"]
    if intent.get("parent"):
        bits.append("tiến trình cha: " + ", ".join(intent["parent"]))
    if intent.get("child"):
        bits.append("sinh tiến trình con: " + ", ".join(intent["child"]))
    if intent.get("command"):
        bits.append("dòng lệnh chứa: " + ", ".join(intent["command"]))
    if intent.get("chaining"):
        bits.append("theo chuỗi nhiều tầng")
    bits.append(f"mức độ {intent.get('severity') or 'medium'}")
    return "; ".join(bits)


async def draft_turn(description: str, *, state: Optional[Dict[str, Any]] = None, confirm: bool = False,
                     citations: Any = None, extractor: Optional[Callable] = None) -> Dict[str, Any]:
    """One turn of the drafter. Returns a stage: need_input | confirm | draft | error. Nothing is persisted."""
    extractor = extractor or RA.extract_grounded
    base = RA.sanitize(state)[0] if isinstance(state, dict) else RA.blank_intent()
    notices: List[str] = []
    if description and str(description).strip():
        intent, notices, _suggestions = await extractor(str(description)[:2000], base)
    else:
        intent = base

    open_qs = RA.questions(intent)
    paraphrase = _paraphrase(intent)
    if open_qs:
        return {"stage": "need_input", "intent": intent, "questions": open_qs, "paraphrase": paraphrase,
                "notices": notices, "persisted": False,
                "message": "Cần thêm thông tin trước khi soạn rule nháp — trả lời các câu hỏi rồi gửi lại."}

    if not confirm:
        return {"stage": "confirm", "intent": intent, "paraphrase": paraphrase, "notices": notices,
                "persisted": False,
                "message": (f"Tôi hiểu ý bạn là: {paraphrase}. Đúng chưa? Gửi lại với confirm=true để tôi xuất "
                            "rule NHÁP, hoặc mô tả thêm để chỉnh.")}

    try:
        yaml_text, rule = RA.compile_rule(intent, description=paraphrase)
    except Exception as exc:  # noqa: BLE001 - surface the reason, never persist a broken draft
        return {"stage": "error", "intent": intent, "paraphrase": paraphrase, "persisted": False,
                "error": str(exc)[:200], "message": "Chưa soạn được rule nháp từ mô tả hiện tại; mô tả rõ hơn."}

    cites = _clean_citations(citations)
    if cites:  # evidence links attached BY CODE (CVE/advisory), deduped into references
        refs = list(rule.get("references") or [])
        for url in cites:
            if url not in refs:
                refs.append(url)
        rule["references"] = refs
        yaml_text = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)

    return {"stage": "draft", "intent": intent, "paraphrase": paraphrase, "draft_yaml": yaml_text,
            "citations": cites, "persisted": False,
            "message": ("Đây là rule NHÁP — CHƯA lưu vào detection_rules, CHƯA bật. "
                        "Kiểm định qua /cve-agent/rule/validate trước khi dùng.")}
