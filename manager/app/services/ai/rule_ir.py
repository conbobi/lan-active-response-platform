"""Intermediate representation (IR) of the AI Rule Generator and the hard field validator.

The IR keeps the slot names the Rule Assistant UI already edits (platform, parent, child, command, …);
``RuleIR`` is the strict check behind them. ``IR_TO_SIGMA`` documents which Sigma field each slot
becomes, and ``field_problems`` refuses any rule that references a field the Agent does not report,
so the Detection Engine never receives a rule that could not fire.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.services.detection import sigma_runtime

# Sigma fields backed by process telemetry the Agent sends (agent.py PROCESS_LIST: name, exe, cmdline,
# username; the parent_* values are resolved by the Manager from the same snapshot).
AGENT_FIELDS = ("Image", "ParentImage", "CommandLine", "ParentCommandLine", "ProcessName", "ParentProcessName",
                "User")

# Slot → Sigma field/modifier written by rule_assistant.compile_rule (documented in docs/kien-truc/AI_RULE_GENERATOR_PIPELINE.md).
IR_TO_SIGMA: Dict[str, str] = {
    "parent": "ParentCommandLine|contains",
    "child": "Image|endswith",
    "command": "CommandLine|re",
    "chaining": "CommandLine|re",
    "platform": "logsource.product",
    "severity": "level",
    "mitre": "tags",
    "title": "title",
}

_VALUE = Field(default_factory=list, max_length=10)


class RuleIR(BaseModel):
    """Strict schema of a detection intent (extra keys are rejected)."""

    model_config = ConfigDict(extra="forbid")

    platform: Optional[Literal["linux", "windows"]] = None
    parent: List[str] = _VALUE
    parent_hint: Optional[str] = Field(default=None, max_length=80)
    child: List[str] = _VALUE
    command: List[str] = _VALUE
    chaining: bool = False
    severity: Literal["low", "medium", "high", "critical"] = "medium"
    mitre: List[str] = Field(default_factory=list, max_length=3)
    title: Optional[str] = Field(default=None, max_length=120)

    @field_validator("parent", "child", "command")
    @classmethod
    def _values(cls, values: List[str]) -> List[str]:
        for value in values:
            if not value.strip() or len(value) > 200:
                raise ValueError("giá trị rỗng hoặc dài quá 200 ký tự")
        return values

    @field_validator("mitre")
    @classmethod
    def _mitre(cls, values: List[str]) -> List[str]:
        bad = [v for v in values if not re.fullmatch(r"T\d{4}(\.\d{3})?", v)]
        if bad:
            raise ValueError(f"mã MITRE không hợp lệ: {', '.join(bad)}")
        return values


def validate_ir(intent: Dict[str, Any]) -> List[str]:
    """Problems with an intent against RuleIR (empty = valid)."""
    try:
        RuleIR.model_validate(intent)
        return []
    except Exception as exc:  # pydantic.ValidationError
        errors = getattr(exc, "errors", None)
        if callable(errors):
            return [f"{'.'.join(map(str, e['loc'])) or 'intent'}: {e['msg']}" for e in errors()]
        return [str(exc)]


def _field_name(key: str) -> str:
    return str(key).split("|", 1)[0].strip()


def field_problems(rule: Dict[str, Any]) -> List[str]:
    """Fields of the rule's detection that the Agent does not report (empty = every field is backed by telemetry)."""
    allowed = {f.lower() for f in AGENT_FIELDS}
    problems: List[str] = []
    detection = rule.get("detection") if isinstance(rule, dict) else None
    for name, block in (detection or {}).items():
        if name == "condition":
            continue
        for mapping in block if isinstance(block, list) else [block]:
            if not isinstance(mapping, dict):
                continue
            for key in mapping:
                field = _field_name(key)
                if field.lower() not in allowed or field.lower() not in sigma_runtime.FIELD_ALIASES:
                    problems.append(field)
    return list(dict.fromkeys(problems))


class UnknownFieldError(ValueError):
    """The compiled rule references fields the Agent does not report."""

    def __init__(self, fields: List[str]):
        super().__init__(f"Trường {', '.join(fields)} không có trong dữ liệu Agent gửi lên")
        self.fields = list(fields)


def field_question(problems: List[str]) -> Dict[str, Any]:
    """Clarification in the Rule Assistant's existing question format."""
    return {"slot": "child", "allow_text": True, "options": [],
            "text": (f"Trường {', '.join(problems)} không có trong dữ liệu Agent gửi lên, vui lòng chọn trường khác "
                     f"trong danh sách: [{', '.join(AGENT_FIELDS)}]. Mô tả lại tiến trình, tiến trình cha hoặc "
                     "dòng lệnh cần phát hiện.")}


__all__ = ["AGENT_FIELDS", "IR_TO_SIGMA", "RuleIR", "UnknownFieldError", "field_problems", "field_question", "validate_ir"]
