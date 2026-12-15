"""Validate a Sigma rule against the official SigmaHQ JSON schema (knowledge/sigma/).

The manager image does not ship the ``jsonschema`` package, so this module interprets the keywords the
SigmaHQ schema actually uses: type, required, properties, additionalProperties, items, anyOf, oneOf,
const, pattern, minLength, maxLength, uniqueItems and format (uuid, date). ``supported_keywords()`` lets a
test fail loudly if a future copy of the schema introduces a keyword this interpreter does not know.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, List

SCHEMA_PATH = Path(__file__).resolve().parents[3] / "knowledge" / "sigma" / "sigma-detection-rule-schema.json"
# Annotations that never constrain a value.
_ANNOTATIONS = {"$schema", "title", "description"}
_KEYWORDS = {"type", "required", "properties", "additionalProperties", "items", "anyOf", "oneOf", "const",
             "pattern", "minLength", "maxLength", "uniqueItems", "format"}
_TYPES = {"object": dict, "array": list, "string": str, "boolean": bool}


@lru_cache(maxsize=1)
def schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def supported_keywords() -> set:
    return set(_KEYWORDS)


def _is_type(value: Any, name: str) -> bool:
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if name == "null":
        return value is None
    kind = _TYPES.get(name)
    return kind is not None and isinstance(value, kind) and not (kind is not bool and isinstance(value, bool))


def _format_ok(value: Any, fmt: str) -> bool:
    if not isinstance(value, str):
        return True
    if fmt == "uuid":
        try:
            return str(uuid.UUID(value)) == value.lower()
        except ValueError:
            return False
    if fmt == "date":
        try:
            date.fromisoformat(value)
            return True
        except ValueError:
            return False
    return True  # unknown formats are annotations in JSON Schema 2020-12


def _check(value: Any, node: dict, path: str, errors: List[str]) -> None:
    if not isinstance(node, dict):
        return
    if "type" in node:
        names = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_is_type(value, n) for n in names):
            errors.append(f"{path or 'rule'}: phải có kiểu {'/'.join(names)}")
            return
    if "const" in node and value != node["const"]:
        errors.append(f"{path}: phải bằng {node['const']!r}")
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{path}: ngắn hơn {node['minLength']} ký tự")
        if "maxLength" in node and len(value) > node["maxLength"]:
            errors.append(f"{path}: dài hơn {node['maxLength']} ký tự")
        if "pattern" in node and not re.search(node["pattern"], value):
            errors.append(f"{path}: '{value}' không khớp mẫu {node['pattern']}")
    if "format" in node and not _format_ok(value, node["format"]):
        errors.append(f"{path}: '{value}' không đúng định dạng {node['format']}")
    if isinstance(value, list):
        if node.get("uniqueItems") and len({json.dumps(v, sort_keys=True) for v in value}) != len(value):
            errors.append(f"{path}: có phần tử trùng")
        if isinstance(node.get("items"), dict):
            for i, item in enumerate(value):
                _check(item, node["items"], f"{path}[{i}]", errors)
    if isinstance(value, dict):
        for key in node.get("required", []):
            if key not in value:
                errors.append(f"{path + '.' if path else ''}{key}: thiếu trường bắt buộc")
        props = node.get("properties", {})
        extra = node.get("additionalProperties", True)
        for key, item in value.items():
            sub = f"{path + '.' if path else ''}{key}"
            if key in props:
                _check(item, props[key], sub, errors)
            elif extra is False:
                errors.append(f"{sub}: trường không có trong đặc tả Sigma")
            elif isinstance(extra, dict):
                _check(item, extra, sub, errors)
    for keyword, need_one in (("anyOf", False), ("oneOf", True)):
        if keyword in node:
            passing = sum(1 for option in node[keyword] if not _errors(value, option, path))
            if passing == 0 or (need_one and passing > 1):
                errors.append(f"{path}: không khớp {keyword} của đặc tả Sigma")


def _errors(value: Any, node: dict, path: str) -> List[str]:
    found: List[str] = []
    _check(value, node, path, found)
    return found


def validate(rule: Any) -> List[str]:
    """Problems found against the SigmaHQ schema (empty list = valid)."""
    return _errors(rule, schema(), "")


__all__ = ["SCHEMA_PATH", "schema", "supported_keywords", "validate"]
