"""Grounding for the AI Rule Generator: find an existing rule similar to the request before generating.

Reference rules are SigmaHQ Linux process_creation rules (knowledge/sigma_reference/, DRL 1.1). Matching is
plain keyword overlap with a curated keyword list per rule (index.yaml): a rule is used when at least
``min_hits`` distinct keywords occur in the analyst's request. No embeddings.

A matched rule is translated (deterministically) into the Rule Assistant's intent slots and placed in the
prompt; the model edits that intent instead of starting from nothing. Any value the model keeps from the
reference but the analyst never wrote is NOT accepted: it becomes a suggestion the analyst must confirm.
"""
from __future__ import annotations

import logging
import posixpath
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from app.services.ai import rule_ir

logger = logging.getLogger(__name__)

REFERENCE_DIR = Path(__file__).resolve().parents[3] / "knowledge" / "sigma_reference"
SOURCE_URL = "https://github.com/SigmaHQ/sigma/blob/master/rules/linux/process_creation/"
SLOTS = ("parent", "child", "command")
SLOT_LABELS = {"parent": "tiến trình cha", "child": "tiến trình", "command": "từ khóa dòng lệnh"}
KEEP_ALL = "Giữ tất cả gợi ý"
SKIP = "Không dùng gợi ý"
LEVELS = {"informational": "low", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}


@dataclass(frozen=True)
class Reference:
    file: str
    id: str
    title: str
    author: str
    level: str
    keywords: Tuple[str, ...]
    intent: Dict[str, Any] = field(hash=False, compare=False)

    @property
    def url(self) -> str:
        return SOURCE_URL + self.file

    def summary(self) -> Dict[str, Any]:
        return {"id": self.id, "title": self.title, "file": self.file, "author": self.author, "url": self.url}


def _base(value: str) -> str:
    return posixpath.basename(str(value).strip().replace("\\", "/")) or str(value).strip()


def reference_intent(rule: Dict[str, Any]) -> Dict[str, Any]:
    """SigmaHQ rule → intent slots. Only field/modifier pairs the intent can express are kept; filters,
    ``|all``, ``|re`` and ``Image|contains/startswith`` are skipped. Several selections are merged, so the
    result is an approximation that serves as a starting point, never as a rule on its own."""
    intent = {"platform": "linux", "parent": [], "parent_hint": None, "child": [], "command": [],
              "chaining": False, "severity": LEVELS.get(str(rule.get("level") or "medium"), "medium"),
              "mitre": [], "title": str(rule.get("title") or "")[:120] or None}
    for name, block in (rule.get("detection") or {}).items():
        if name == "condition" or str(name).startswith("filter"):
            continue
        for mapping in block if isinstance(block, list) else [block]:
            if not isinstance(mapping, dict):
                continue
            for key, value in mapping.items():
                field_name, *mods = str(key).split("|")
                values = [str(v) for v in (value if isinstance(value, list) else [value]) if v is not None]
                if "all" in mods or "re" in mods or len(mods) > 1:
                    continue
                mod = mods[0] if mods else ""
                if field_name == "ParentImage" and mod == "endswith":
                    intent["parent"] += [_base(v) for v in values]
                elif field_name == "ParentCommandLine" and mod in ("", "contains"):
                    intent["parent"] += [v.strip() for v in values]
                elif field_name == "Image" and mod == "endswith":
                    intent["child"] += [_base(v) for v in values]
                elif field_name == "CommandLine" and mod in ("", "contains", "endswith"):
                    intent["command"] += [v.strip() for v in values]
    for slot in SLOTS:
        intent[slot] = list(dict.fromkeys(v for v in intent[slot] if v))[:10]
    intent["mitre"] = [t.split(".", 1)[1].upper() for t in rule.get("tags") or []
                       if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", str(t))][:3]
    return intent


@lru_cache(maxsize=1)
def references() -> Tuple[Reference, ...]:
    """Reference rules from disk. A rule using a field the Agent does not report is excluded (and logged)."""
    index = yaml.safe_load((REFERENCE_DIR / "index.yaml").read_text(encoding="utf-8"))
    loaded: List[Reference] = []
    for entry in index.get("rules", []):
        rule = yaml.safe_load((REFERENCE_DIR / entry["file"]).read_text(encoding="utf-8"))
        unknown = rule_ir.field_problems(rule)
        if unknown:
            logger.warning("Reference %s skipped: fields %s are not in Agent telemetry", entry["file"], unknown)
            continue
        loaded.append(Reference(file=entry["file"], id=str(rule["id"]), title=str(rule["title"]),
                                author=str(rule.get("author") or ""), level=str(rule.get("level") or "medium"),
                                keywords=tuple(str(k).lower() for k in entry["keywords"]),
                                intent=reference_intent(rule)))
    return tuple(loaded)


def min_hits() -> int:
    index = yaml.safe_load((REFERENCE_DIR / "index.yaml").read_text(encoding="utf-8"))
    return int(index.get("min_hits", 2))


def _hit(keyword: str, text: str) -> bool:
    return re.search(rf"(?<![\w-]){re.escape(keyword)}(?![\w-])", text) is not None


def find_reference(text: str, platform: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Best reference for the request, or None. Ties keep index order (deterministic)."""
    if platform == "windows" or not text.strip():
        return None
    lowered = re.sub(r"\s+", " ", text.lower())
    threshold = min_hits()
    best: Optional[Tuple[int, Reference, List[str]]] = None
    for ref in references():
        hits = [k for k in ref.keywords if _hit(k, lowered)]
        if len(hits) >= threshold and (best is None or len(hits) > best[0]):
            best = (len(hits), ref, hits)
    if best is None:
        return None
    count, ref, hits = best
    return {**ref.summary(), "hits": hits, "score": count, "min_hits": threshold, "intent": ref.intent}


def prompt_block(match: Dict[str, Any]) -> str:
    intent = match["intent"]
    shown = {k: intent[k] for k in ("parent", "child", "command", "mitre") if intent.get(k)}
    return ("Reference rule (SigmaHQ, " + match["id"] + ", '" + match["title"] + "'), as a detection intent: "
            f"{shown}. Start from this intent and edit it to fit the request. Keep a reference value only if the "
            "request is about the same behaviour; remove values that do not fit. Do not add values that are "
            "neither in the request nor in the reference.")


def split_suggestions(model_intent: Dict[str, Any], grounded: Dict[str, Any],
                      match: Optional[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Values the model kept from the reference that ``ground()`` dropped (the analyst never wrote them)."""
    if not match:
        return {}
    out: Dict[str, List[str]] = {}
    for slot in SLOTS:
        reference_values = {v.lower() for v in match["intent"].get(slot, [])}
        dropped = [v for v in model_intent.get(slot, []) if v not in grounded.get(slot, [])]
        kept = [v for v in dropped if v.lower() in reference_values]
        if kept:
            out[slot] = kept
    return out


def suggestion_questions(asks: List[Dict[str, Any]], suggestions: Dict[str, List[str]],
                         grounding: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ask the analyst to confirm reference values, in the existing question format."""
    if not suggestions or not grounding:
        return asks
    asks = [dict(a) for a in asks]
    for slot, values in suggestions.items():
        note = (f"Rule tham chiếu SigmaHQ '{grounding['title']}' gợi ý {SLOT_LABELS[slot]}: {', '.join(values)}. "
                "Bạn chưa nêu các giá trị này, nên chúng chỉ được dùng khi bạn xác nhận.")
        existing = next((a for a in asks if a["slot"] == slot), None)
        if existing:
            existing["options"] = list(dict.fromkeys(values + list(existing.get("options") or [])))
            existing["text"] = f"{existing['text']} {note}"
        else:
            asks.append({"slot": slot, "source": "reference", "allow_text": True,
                         "text": note + " Chọn giá trị muốn giữ, hoặc gõ nhiều giá trị cách nhau bằng dấu phẩy.",
                         "options": ([f"{KEEP_ALL}: {', '.join(values)}"] if len(values) > 1 else [])
                         + values + [SKIP]})
    return asks


def resolve_answer(slot: str, value: Any, suggestions: Dict[str, List[str]]) -> Tuple[Optional[str], Dict[str, List[str]]]:
    """Answer to a question carrying reference suggestions → (value to apply or None, remaining suggestions)."""
    remaining = {k: v for k, v in (suggestions or {}).items() if k != slot}
    if slot not in (suggestions or {}):
        return value, remaining
    text = str(value).strip()
    if text == SKIP:
        return None, remaining
    if text.startswith(KEEP_ALL):
        return ", ".join(suggestions[slot]), remaining
    return value, remaining


__all__ = ["KEEP_ALL", "SKIP", "Reference", "find_reference", "prompt_block", "reference_intent", "references",
           "resolve_answer", "split_suggestions", "suggestion_questions"]
