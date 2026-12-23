"""Rule Assistant: natural language → clarifying questions → deterministic rule.

The model never writes Sigma. It only fills a small detection intent from what the analyst typed.
Every extracted value must be grounded in the analyst's own words; anything the model guessed is
dropped and turned into a question instead. Answers to questions are merged without the model.
A fixed compiler turns the complete intent into the Sigma subset the Detection Engine executes, so
the stored rule is always runnable and always says exactly what the analyst confirmed.
"""
from __future__ import annotations

import json
import posixpath
import re
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

import yaml
from sqlalchemy import select

from app.models.process_info import ProcessInfo
from app.services.ai.ai_client import DEFAULT_MODEL, OLLAMA_URL
from app.services.ai.ollama_json import GenerationError, generate_json
from app.services.ai import rule_extract_cache
from app.services.detection import sigma_runtime

SEVERITIES = ("low", "medium", "high", "critical")
NARRATIVE = re.compile(r"\b(adversar(?:y|ies)|attackers?|exploit\w*|malicious|suspicious|threat actors?|hackers?)\b", re.I)
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "mksh", "ash", "fish", "busybox"}
INTERPRETERS = {"python", "python2", "python3", "node", "nodejs", "java", "php", "ruby", "perl", "pwsh"}
WINDOWS_BROAD = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "rundll32.exe"}
GENERIC_SHELL = {"shell", "shells", "unix shell", "command shell", "interactive shell", "terminal"}
DEFAULT_SHELLS = {"linux": ["sh", "bash", "dash", "zsh"], "windows": ["cmd.exe", "powershell.exe", "pwsh.exe"]}
WEB_SERVERS = ("nginx", "apache2", "httpd", "gunicorn", "uwsgi", "php-fpm", "lighttpd", "caddy", "node", "java")
CHAINING_REGEX = r"[;|&`]|\$\("
CHAINING_WORDS = re.compile(r"inject|chain|metachar|nối lệnh|chèn lệnh|tiêm lệnh|ghép lệnh|;|&&|\|\||`|\$\(", re.I)
# "window" (typed without the s), "CMD" and "power shell" were not recognised, so a request naming Windows, CMD and
# PowerShell was asked "Linux hay Windows?" and its PowerShell was dropped as an AI guess (04/12/2026).
WINDOWS_HINT = re.compile(r"\bwindows?\b|\.exe\b|power\s*shell|\bpwsh\b|\bcmd\b|registry|lsass", re.I)
LINUX_HINT = re.compile(r"\blinux\b|\bubuntu\b|\bdebian\b|\bcentos\b|/bin/|/usr/|\bbash\b|\bsystemd\b", re.I)

EMPTY_INTENT: Dict[str, Any] = {
    "platform": None, "parent": [], "parent_hint": None, "child": [], "command": [], "chaining": False,
    "severity": "medium", "mitre": [], "title": None,
}

INTENT_SCHEMA = {
    "type": "object",
    "properties": {
        "platform": {"enum": ["linux", "windows", "unknown"]},
        "parent": {"type": "array", "items": {"type": "string"}, "maxItems": 6},
        "parent_hint": {"type": "string"},
        "child": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
        "command": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
        "chaining": {"type": "boolean"},
        "severity": {"enum": list(SEVERITIES)},
        "mitre": {"type": "array", "items": {"type": "string", "pattern": "^T[0-9]{4}(\\.[0-9]{3})?$"}, "maxItems": 3},
        "title": {"type": "string"},
    },
    "required": ["platform", "parent", "parent_hint", "child", "command", "chaining", "severity", "mitre", "title"],
    "additionalProperties": False,
}

SYSTEM = (
    "You turn a SOC analyst's detection request into a JSON detection intent for process creation events. "
    "The analyst may write in Vietnamese or English. No Markdown, no prose.\n"
    "parent: the parent process that starts the suspicious process, exactly as the analyst named it "
    "(executable, service or script name such as nginx or app.py). Empty when not named.\n"
    "parent_hint: a short English description of the parent when the analyst describes it without naming it "
    "(for example 'web server' or 'database'); empty string otherwise.\n"
    "child: names of the processes to detect (for example bash, sh, powershell.exe). "
    "command: literal command words or arguments the analyst wants to see in the command line (for example whoami, curl). "
    "chaining: true only when the analyst mentions command injection, chaining or shell metacharacters.\n"
    "Copy values from the request; never invent process names. Never use words such as attacker, exploit or malicious as values.\n"
    "platform: linux, windows, or unknown when not stated or implied. "
    "mitre: ATT&CK technique ids that fit (for example T1059.004). title: a short English rule title."
)


def blank_intent() -> Dict[str, Any]:
    return {k: (list(v) if isinstance(v, list) else v) for k, v in EMPTY_INTENT.items()}


def _strings(values: Any, limit: int = 10, size: int = 200) -> List[str]:
    if isinstance(values, str):
        values = [v for v in re.split(r"[,\n]", values)]
    out: List[str] = []
    for value in values or []:
        text = str(value).strip().strip("'\"").strip()
        if text and len(text) <= size and text.lower() not in (o.lower() for o in out):
            out.append(text)
    return out[:limit]


def _base(value: str) -> str:
    return posixpath.basename(value.replace("\\", "/")).lower()


def sanitize(raw: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Normalise an intent (from the model, the analyst's form or an answer)."""
    intent, notices = blank_intent(), []
    platform = str(raw.get("platform") or "").lower()
    intent["platform"] = platform if platform in ("linux", "windows") else None
    for key in ("parent", "child", "command"):
        kept = []
        for value in _strings(raw.get(key)):
            if NARRATIVE.search(value):
                notices.append(f"Bỏ '{value}': từ mô tả, không phải dấu hiệu quan sát được.")
            else:
                kept.append(value)
        intent[key] = kept
    # Bare metacharacters (";", "&&") are the chaining signal, not command words.
    symbols = [v for v in intent["command"] if not re.search(r"[0-9A-Za-z]", v)]
    if symbols:
        intent["command"] = [v for v in intent["command"] if v not in symbols]
        raw = {**raw, "chaining": True}
    hint = str(raw.get("parent_hint") or "").strip()
    intent["parent_hint"] = hint[:80] or None
    intent["chaining"] = bool(raw.get("chaining"))
    severity = str(raw.get("severity") or "medium").lower()
    intent["severity"] = severity if severity in SEVERITIES else "medium"
    intent["mitre"] = [m.upper() for m in _strings(raw.get("mitre"), 3, 12)
                       if re.fullmatch(r"T\d{4}(\.\d{3})?", m.upper())]
    title = str(raw.get("title") or "").strip()
    intent["title"] = title[:120] or None
    return intent, notices


def ground(intent: Dict[str, Any], text: str) -> List[str]:
    """Drop values the analyst never wrote (model guesses); returns notices. Mutates ``intent``."""
    notices: List[str] = []
    lowered = re.sub(r"power\s+shell", "powershell", text.lower())

    def written(needle: str) -> bool:
        return bool(needle) and re.search(rf"(?<![0-9a-z]){re.escape(needle)}(?![0-9a-z])", lowered) is not None

    for key, label in (("parent", "tiến trình cha"), ("child", "tiến trình"), ("command", "từ khóa lệnh")):
        kept = []
        for value in intent[key]:
            needle = value.lower()
            if written(needle) or written(_base(needle)) or written(needle.removesuffix(".exe")):
                kept.append(value)
            else:
                notices.append(f"AI đoán {label} '{value}' nhưng bạn chưa nêu; cần bạn xác nhận.")
                if key == "parent" and not intent.get("parent_hint"):
                    intent["parent_hint"] = "process you described"
        intent[key] = kept
    if intent["chaining"] and not CHAINING_WORDS.search(text):
        intent["chaining"] = False
    if not intent["child"] and re.search(r"\bshells?\b", lowered):
        intent["child"] = ["shell"]  # a generic "shell" is expanded to the platform's shells at compile time
    if not (WINDOWS_HINT.search(text) or LINUX_HINT.search(text)):
        intent["platform"] = None
    if intent["platform"] is None:
        if WINDOWS_HINT.search(text) and not LINUX_HINT.search(text):
            intent["platform"] = "windows"
        elif LINUX_HINT.search(text) and not WINDOWS_HINT.search(text):
            intent["platform"] = "linux"
    elif intent["platform"] == "linux" and WINDOWS_HINT.search(text) and not LINUX_HINT.search(text):
        intent["platform"] = None
    elif intent["platform"] == "windows" and LINUX_HINT.search(text) and not WINDOWS_HINT.search(text):
        intent["platform"] = None
    return notices


def merge(base: Dict[str, Any], update: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in update.items():
        if key in ("parent", "child", "command", "mitre"):
            merged[key] = _strings(list(base.get(key) or []) + list(value or []), 10)
        elif value not in (None, "", False) or key == "chaining":
            merged[key] = value if key != "chaining" else bool(base.get("chaining") or value)
    return merged


def _children(intent: Dict[str, Any]) -> List[str]:
    """Child names with a generic 'shell' expanded to the platform's real shells."""
    out: List[str] = []
    for child in intent["child"]:
        if child.lower() in GENERIC_SHELL:
            out += DEFAULT_SHELLS.get(intent["platform"] or "linux", [])
        else:
            out.append(child)
    return list(dict.fromkeys(out))


def _broad_child(intent: Dict[str, Any]) -> bool:
    names = {_base(c) for c in _children(intent)}
    return bool(names) and names <= (SHELLS | INTERPRETERS | WINDOWS_BROAD | {n.removesuffix(".exe") for n in WINDOWS_BROAD})


def _runtime_ignored(intent: Dict[str, Any]) -> bool:
    """The runtime safe-process policy drops these children unless the rule pins the parent, so a rule
    without a parent would be stored, validated and never fire."""
    if intent["parent"] or not intent["child"]:
        return False
    safe = {p.lower() for p in sigma_runtime.SAFE_PROCESSES}
    return any(_base(c) in safe or (_base(c) == "dash" and "sh" in safe) for c in _children(intent))


def _bare_parent(intent: Dict[str, Any]) -> List[str]:
    return [p for p in intent["parent"] if _base(p) in INTERPRETERS or _base(p) in SHELLS]


def _foreign_children(intent: Dict[str, Any]) -> List[str]:
    """Process names that cannot occur on the chosen platform (a /bin/sh rule with product: windows)."""
    if intent["platform"] == "windows":
        return [c for c in intent["child"] if c.startswith("/") or _base(c) in SHELLS]
    if intent["platform"] == "linux":
        return [c for c in intent["child"] if "\\" in c or _base(c).endswith(".exe")]
    return []


def questions(intent: Dict[str, Any], observed: Dict[str, List[str]] | None = None) -> List[Dict[str, Any]]:
    """What is still missing or too broad to build a precise rule. Empty list = ready."""
    observed = observed or {}
    asks: List[Dict[str, Any]] = []
    if intent["platform"] is None:
        seen = observed.get("platforms") or []
        text = "Rule áp dụng cho máy Linux hay Windows?"
        if len(seen) == 1:
            text += (f" Telemetry tiến trình 24 giờ qua chỉ có máy {seen[0].capitalize()}; "
                     "đây là gợi ý, cần bạn xác nhận.")
        asks.append({"slot": "platform", "text": text,
                     "options": seen + [p for p in ("linux", "windows") if p not in seen], "allow_text": False})
    foreign = _foreign_children(intent)
    if foreign:
        asks.append({"slot": "child", "replace": foreign,
                     "text": f"'{', '.join(foreign)}' không phải tiến trình của {intent['platform'].capitalize()}. "
                             "Chọn tiến trình đúng nền tảng hoặc đổi nền tảng.",
                     "options": DEFAULT_SHELLS[intent["platform"]], "allow_text": True})
        other = "linux" if intent["platform"] == "windows" else "windows"
        asks.append({"slot": "platform", "text": f"Hoặc đổi nền tảng của rule sang {other.capitalize()}?",
                     "options": [other, intent["platform"]], "allow_text": False})
    bare = _bare_parent(intent)
    if bare:
        asks.append({"slot": "parent", "replace": bare,
                     "text": f"'{', '.join(bare)}' quá chung (mọi script đều chạy bằng nó). Ứng dụng/script cụ thể là gì?",
                     "options": observed.get("scripts", []), "allow_text": True})
    elif not intent["parent"] and intent.get("parent_hint"):
        asks.append({"slot": "parent",
                     "text": f"Tiến trình cha ({intent['parent_hint']}) cụ thể là gì? Chọn tiến trình Agent đang thấy hoặc gõ tên.",
                     "options": observed.get("parents", []), "allow_text": True})
    if not intent["child"] and not intent["command"] and not intent["chaining"]:
        asks.append({"slot": "child", "text": "Cần phát hiện tiến trình nào được chạy (ví dụ bash, sh, powershell.exe)?",
                     "options": [], "allow_text": True})
    elif _runtime_ignored(intent) and not any(a["slot"] == "parent" for a in asks):
        asks.append({"slot": "parent",
                     "text": f"Detection Engine bỏ qua '{', '.join(intent['child'])}' nếu rule không nêu tiến trình cha "
                             "(chính sách safe-process: shell và interpreter chạy liên tục trên máy). "
                             "Tiến trình cha nào sinh ra nó? Chọn tiến trình Agent đang thấy hoặc gõ tên.",
                     "options": observed.get("parents", []), "allow_text": True})
    elif _broad_child(intent) and not intent["command"] and not intent["chaining"] and not intent["parent"] \
            and not any(a["slot"] == "parent" for a in asks):
        asks.append({"slot": "command",
                     "text": f"'{', '.join(intent['child'])}' chạy rất thường xuyên. Cần thêm tiến trình cha hoặc dấu hiệu lệnh. "
                             "Lệnh nào là đáng ngờ (ví dụ whoami, id, curl)? Hoặc chọn 'nối lệnh' để bắt ; | && $().",
                     "options": ["whoami", "id", "curl", "wget", "nối lệnh (; | && $())"], "allow_text": True,
                     "multi": True})
    return asks


def apply_answer(intent: Dict[str, Any], slot: str, value: Any, replace: Optional[List[str]] = None) -> Dict[str, Any]:
    updated = dict(intent)
    if slot == "platform":
        updated["platform"] = str(value).lower() if str(value).lower() in ("linux", "windows") else None
        return updated
    if slot not in ("parent", "child", "command"):
        raise ValueError(f"Unknown slot {slot}")
    values = _strings(value)
    if slot == "command" and any("nối lệnh" in v.lower() or "chain" in v.lower() for v in values):
        updated["chaining"] = True
        values = [v for v in values if "nối lệnh" not in v.lower() and "chain" not in v.lower()]
    current = [v for v in updated[slot] if v not in (replace or [])]
    updated[slot] = _strings(current + values)
    if slot == "parent" and updated[slot]:
        updated["parent_hint"] = None
    cleaned, _ = sanitize(updated)
    return cleaned


def _parent_value(value: str) -> str:
    # Executable paths match the parent's command line by basename (nginx workers drop the path).
    if "/" in value and " " not in value and re.match(r"^/(usr/)?(s?bin|local/s?bin)/", value):
        return posixpath.basename(value)
    return value


SCRIPT_SUFFIX = re.compile(r"\.(py|pyc|js|php|rb|pl|jar|sh|war)$", re.I)


def _parent_images(intent: Dict[str, Any]) -> Optional[List[str]]:
    """Parents named as programs (ircd, apache2, /usr/sbin/smbd) match on the parent's executable.

    ParentCommandLine|contains also matched any process that merely mentions the name, e.g. logrotate's
    ``sh /etc/init.d/apache2 reload`` (a shell, not apache2). Interpreters and scripts keep the command
    line: their executable carries a version (python3.12) and the script is only in the arguments.
    Returns None when any parent is not a plain program name (one selection cannot mix two fields).
    """
    if intent["platform"] != "linux":
        return None
    out: List[str] = []
    for parent in intent["parent"]:
        value = str(parent).strip()
        if not value or " " in value or ("/" in value and not value.startswith("/")):
            return None
        name = posixpath.basename(value)
        if (not re.fullmatch(r"[A-Za-z0-9_.+-]+", name) or SCRIPT_SUFFIX.search(name)
                or name.rstrip("0123456789.") in INTERPRETERS or name in INTERPRETERS):
            return None
        out.append("/" + name)
    return list(dict.fromkeys(out)) or None


def _child_values(intent: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    for child in _children(intent):
        name = _base(child)
        if intent["platform"] == "windows":
            out.append("\\" + (name if name.endswith(".exe") else name + ".exe"))
        else:
            out.append("/" + name)
            if name == "sh":
                out.append("/dash")  # /bin/sh is dash on Debian/Ubuntu: exe /usr/bin/dash
    return list(dict.fromkeys(out))


def _command_regex(intent: Dict[str, Any]) -> Optional[str]:
    # Word boundaries only where the value itself starts/ends with a word character: "/tmp/" must match
    # "/tmp/x.sh" (a trailing boundary after "/" rejected every path under it).
    parts = [(r"(?<![\w-])" if re.match(r"[\w-]", c) else "") + re.escape(c)
             + (r"(?![\w-])" if re.search(r"[\w-]$", c) else "") for c in intent["command"]]
    if intent["chaining"]:
        parts.insert(0, CHAINING_REGEX)
    return "|".join(parts) if parts else None


# Fixed namespace: the same intent always gets the same Sigma id (uuid5), so recompiling never forks a rule.
RULE_ID_NAMESPACE = uuid.UUID("6f9c2a0e-4c1b-5d8e-9a37-1b2c3d4e5f60")
AUTHOR = "LARP AI Rule Generator"


def rule_id(intent: Dict[str, Any], description: str = "", reference: Optional[Dict[str, Any]] = None) -> str:
    """Deterministic Sigma id from everything that goes into the compiled rule."""
    basis = {k: intent.get(k) for k in sorted(EMPTY_INTENT) if k != "parent_hint"}
    basis["description"] = (description or "")[:500]
    basis["reference"] = (reference or {}).get("id")
    return str(uuid.uuid5(RULE_ID_NAMESPACE, json.dumps(basis, sort_keys=True, ensure_ascii=False)))


def compile_rule(intent: Dict[str, Any], description: str = "",
                 reference: Optional[Dict[str, Any]] = None, *,
                 command_contains: Optional[List[str]] = None,
                 falsepositives: Optional[List[str]] = None) -> Tuple[str, Dict[str, Any]]:
    """Intent → runnable Sigma (single selection). Pure function: no model, no clock, no randomness.

    ``reference`` is the SigmaHQ rule the intent was grounded on (id, author, url); the compiled rule then
    records it as ``related: derived`` with the original author and licence (DRL 1.1).
    Raises ValueError when the intent is incomplete or the result fails the Sigma schema / field checks.
    """
    from app.services.ai import rule_ir, sigma_schema

    ir_problems = rule_ir.validate_ir(intent)
    if ir_problems:
        raise ValueError("Ý định không hợp lệ: " + "; ".join(ir_problems))
    if questions(intent):
        raise ValueError("Intent is incomplete: answer the open questions first")
    selection: Dict[str, Any] = {}
    if intent["parent"]:
        images = _parent_images(intent)
        if images:
            selection["ParentImage|endswith"] = images
        else:
            selection["ParentCommandLine|contains"] = [_parent_value(p) for p in intent["parent"]]
    children = _child_values(intent)
    if children:
        selection["Image|endswith"] = children
    regex = _command_regex(intent)
    if regex:
        selection["CommandLine|re"] = regex
    # PHASE 1: optional sig layer -- idiom tokens pulled from a real incident command line (already
    # scrubbed of volatile IP/port). ANDed into the single selection, so the engine still runs it with
    # condition: selection; the caller keeps the core-only rule as the broad default.
    if command_contains:
        toks = [str(t) for t in command_contains if str(t).strip()]
        if toks:
            selection["CommandLine|contains"] = toks
    if not selection:
        raise ValueError("Rule has no detection criteria")
    title = intent["title"] or _auto_title(intent)
    rule = {
        "title": title,
        "id": rule_id(intent, description, reference),
        "status": "experimental",
        "description": (description or title)[:500],
        "author": AUTHOR,
        "logsource": {"category": "process_creation", "product": intent["platform"]},
        "detection": {"selection": selection, "condition": "selection"},
        "level": intent["severity"],
        "tags": [f"attack.{m.lower()}" for m in (_platform_mitre(intent) or _default_mitre(intent))],
    }
    if not rule["tags"]:
        del rule["tags"]
    if falsepositives:
        fps = [str(f) for f in falsepositives if str(f).strip()]
        if fps:
            rule["falsepositives"] = fps
    if reference and reference.get("id"):
        rule["related"] = [{"id": reference["id"], "type": "derived"}]
        if reference.get("author"):
            rule["author"] = f"{AUTHOR}; dựa trên rule SigmaHQ của {reference['author']}"[:250]
        if reference.get("url"):
            rule["references"] = [reference["url"]]
        rule["license"] = "DRL-1.1"
    supported, reason = sigma_runtime.check_support(rule)
    if not supported:
        raise ValueError(reason)
    unknown_fields = rule_ir.field_problems(rule)
    if unknown_fields:
        raise rule_ir.UnknownFieldError(unknown_fields)
    schema_problems = sigma_schema.validate(rule)
    if schema_problems:
        raise ValueError("Rule không đúng đặc tả Sigma (SigmaHQ schema): " + "; ".join(schema_problems[:5]))
    for pattern in [regex] if regex else []:
        re.compile(pattern)
    return yaml.safe_dump(rule, sort_keys=False, allow_unicode=True), rule


# Sub-techniques that exist on one platform only. The model tagged a Linux bash reverse shell T1059.003
# (Windows Command Shell); such a tag would mislabel every incident the rule raises.
PLATFORM_ONLY_MITRE = {"T1059.001": "windows", "T1059.003": "windows", "T1059.005": "windows",
                       "T1059.004": "linux_or_mac"}


def _platform_mitre(intent: Dict[str, Any]) -> List[str]:
    """Techniques the model proposed, minus those that cannot apply to the rule's platform."""
    def fits(technique):
        only = PLATFORM_ONLY_MITRE.get(technique)
        return only is None or (only == "windows") == (intent["platform"] == "windows")
    return [m for m in intent["mitre"] if fits(m)]


def _default_mitre(intent: Dict[str, Any]) -> List[str]:
    """Fixed technique mapping for the interpreter the rule detects (used only when none was given)."""
    names = {_base(c) for c in _children(intent)}
    if intent["platform"] == "linux" and names & SHELLS:
        return ["T1059.004"]
    if names & {"powershell.exe", "pwsh.exe", "powershell", "pwsh"}:
        return ["T1059.001"]
    if names & {"cmd.exe", "cmd"}:
        return ["T1059.003"]
    return []


def _auto_title(intent: Dict[str, Any]) -> str:
    parts = []
    if intent["parent"]:
        parts.append(f"{', '.join(_base(p) for p in intent['parent'][:2])} spawning")
    if intent["child"]:
        parts.append(", ".join(_base(c) for c in _children(intent)[:3]))
    else:
        parts.append("process")
    if intent["command"] or intent["chaining"]:
        parts.append("with suspicious command line")
    return " ".join(parts).strip().capitalize()[:120]


async def extract(text: str, intent: Dict[str, Any], *, context: str = "", url: str = OLLAMA_URL,
                  model: str = DEFAULT_MODEL) -> Tuple[Dict[str, Any], List[str]]:
    """One model call: analyst message → grounded intent merged into the current one."""
    merged, notices, _ = await extract_grounded(text, intent, context=context, url=url, model=model)
    return merged, notices


async def extract_grounded(text: str, intent: Dict[str, Any], *, context: str = "", reference=None,
                           url: str = OLLAMA_URL, model: str = DEFAULT_MODEL
                           ) -> Tuple[Dict[str, Any], List[str], Dict[str, List[str]]]:
    """Like ``extract``; with a reference rule (rule_grounding.find_reference) the model edits that rule's intent.

    Returns (intent, notices, suggestions): suggestions are reference values the analyst did not write; they
    are not in the intent and must be confirmed by the analyst before they are used.
    """
    from app.services.ai import rule_grounding

    known = {k: v for k, v in intent.items() if v not in (None, [], False, "medium")}
    user = f"Request:\n{text.strip()[:2000]}"
    if known:
        user += f"\n\nAlready known (keep unless the request changes it): {known}"
    if reference:
        user += "\n\n" + rule_grounding.prompt_block(reference)
    cache_key = rule_extract_cache.make_key(model, SYSTEM, INTENT_SCHEMA, user)
    data = rule_extract_cache.get(cache_key)
    if data is None:  # RAM miss: try the persistent layer (survives restart) before the model
        data = await rule_extract_cache.get_persistent(model, SYSTEM, INTENT_SCHEMA, user)
        if data is not None:
            rule_extract_cache.put(cache_key, data)
    if data is None:
        data = await generate_json(url, model, SYSTEM, user, INTENT_SCHEMA, num_predict=320,
                                   timeout_env="ASSISTANT_TIMEOUT_SECONDS", default_timeout=120.0)
        rule_extract_cache.put(cache_key, data)
        await rule_extract_cache.put_persistent(model, SYSTEM, INTENT_SCHEMA, user, data)
    fresh, notices = sanitize(data)
    proposed = {k: list(fresh[k]) for k in rule_grounding.SLOTS}
    notices += ground(fresh, f"{context}\n{text}")
    suggestions = rule_grounding.split_suggestions(proposed, fresh, reference)
    if suggestions:
        suggested = {v for values in suggestions.values() for v in values}
        notices = [n for n in notices if not (n.startswith("AI đoán") and any(f"'{v}'" in n for v in suggested))]
        if "parent" in suggestions and not fresh["parent"] and fresh.get("parent_hint") == "process you described":
            fresh["parent_hint"] = None  # the parent question comes from the reference suggestion instead
        notices.append(f"Dùng rule tham chiếu SigmaHQ '{reference['title']}' ({reference['id']}); "
                       f"{sum(len(v) for v in suggestions.values())} giá trị gợi ý từ rule đó cần bạn xác nhận.")
    elif reference:
        notices.append(f"Dùng rule tham chiếu SigmaHQ '{reference['title']}' ({reference['id']}) làm điểm xuất phát.")
    if fresh["platform"] is None and intent.get("platform"):
        fresh["platform"] = intent["platform"]
    merged = merge(intent, fresh)
    if intent.get("parent") and fresh["parent_hint"] and not fresh["parent"]:
        merged["parent_hint"] = None
    return sanitize(merged)[0], notices, suggestions


async def recent_process_rows(db, hours: int = 24, limit: int = 20000) -> List[ProcessInfo]:
    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = (select(ProcessInfo).where(ProcessInfo.created_at >= since)
            .order_by(ProcessInfo.created_at.desc()).limit(limit))
    return list((await db.scalars(stmt)).all())


async def observed_options(db, hours: int = 24) -> Dict[str, List[str]]:
    """Real processes the Agents reported recently, offered as answers (never auto-selected)."""
    rows = await recent_process_rows(db, hours, 5000)
    scripts, parents, platforms = [], [], set()
    for row in rows:
        path = str(row.exe or row.exe_path or "")
        if path.startswith("/"):
            platforms.add("linux")
        elif re.match(r"^[A-Za-z]:\\", path):
            platforms.add("windows")
        name = _base(row.name or "")
        cmd = str(row.cmdline or "")
        if name.rstrip("0123456789.") in INTERPRETERS or name in INTERPRETERS:
            script = next((t for t in cmd.split()[1:] if re.search(r"\.(py|js|php|rb|pl|jar)$", t)), None)
            if script and script not in scripts:
                scripts.append(script)
                if script not in parents:
                    parents.append(script)
        elif any(name.startswith(w) for w in WEB_SERVERS) and name not in parents:
            parents.append(name)
    return {"scripts": scripts[:8], "parents": parents[:10], "platforms": sorted(platforms)}


async def recent_instance_events(db, hours: int = 24, limit: int = 100000) -> Tuple[List[Dict[str, Any]], int]:
    """Process creations the Agents reported in the last ``hours`` (exec events and snapshots alike),
    each with the parent recorded when the process was observed. Returns (events, observation batches).

    ``process_info`` only holds the latest snapshot per Agent (it is replaced on every PROCESS_LIST), so a
    dry-run over it covered minutes, not hours, and never saw short-lived processes.
    """
    from app.models.process_instance import ProcessInstance

    since = datetime.now(timezone.utc) - timedelta(hours=hours)
    stmt = (select(ProcessInstance).where(ProcessInstance.last_seen >= since, ProcessInstance.partial.is_(False))
            .order_by(ProcessInstance.first_seen.desc()).limit(limit))
    rows = list((await db.scalars(stmt)).all())
    by_pid: Dict[Tuple[str, int], List[Any]] = defaultdict(list)
    for row in rows:
        by_pid[(row.agent_id, row.pid)].append(row)
    events, batches = [], set()
    for row in rows:
        if not (row.exe or row.name):
            continue
        batches.add((row.agent_id, row.first_seen))
        event = {"agent_id": row.agent_id, "pid": row.pid, "parent_pid": row.parent_pid, "name": row.name,
                 "exe": row.exe, "cmdline": row.cmdline, "process_start_time": row.process_start_time,
                 "username": row.username}
        parent = row.parent_snapshot if isinstance(row.parent_snapshot, dict) else None
        if parent and parent.get("pid") == row.parent_pid:
            source = "parent_snapshot"
        else:
            # Same Agent, same PID, started no later than the child: the latest such instance (PID reuse).
            started = row.process_start_time or float("inf")
            older = [p for p in by_pid.get((row.agent_id, row.parent_pid), [])
                     if p.process_start_time is not None and p.process_start_time <= started]
            match = max(older, key=lambda p: p.process_start_time, default=None)
            parent = ({"name": match.name, "exe": match.exe, "cmdline": match.cmdline,
                       "process_start_time": match.process_start_time} if match else None)
            source = "process_history"
        if parent:
            event.update({"parent_name": parent.get("name"), "parent_exe": parent.get("exe"),
                          "parent_cmdline": parent.get("cmdline"),
                          "parent_process_start_time": parent.get("process_start_time"), "parent_source": source})
        events.append(sigma_runtime.normalize_event(event))
    return events, len(batches)


async def preview_recent(rule: Dict[str, Any], db, hours: int = 24) -> Dict[str, Any]:
    """Dry-run the rule on the process creations recorded in the last ``hours`` (unlabelled)."""
    events, batches = await recent_instance_events(db, hours)
    title = str(rule.get("title") or "")
    mitre = [str(t).split(".", 1)[-1].upper() for t in rule.get("tags") or []]
    category = sigma_runtime.logsource_category(rule)
    candidates = [] if ("network" in category or "file" in category) else events
    seen, samples = set(), []
    for event in sigma_runtime.matching_events(rule, candidates, mitre=mitre, name=title):
        key = (event.get("agent_id"), event.get("pid"), event.get("process_start_time"))
        if key in seen:
            continue
        seen.add(key)
        if len(samples) < 5:
            samples.append({"agent_id": event.get("agent_id"), "pid": event.get("pid"), "name": event.get("name"),
                            "cmdline": str(event.get("cmdline") or "")[:300],
                            "parent_cmdline": str(event.get("parent_cmdline") or "")[:300],
                            "parent_exe": str(event.get("parent_exe") or "")[:300]})
    return {"hours": hours, "snapshots": batches, "processes_scanned": len(events), "source": "process_instances",
            "matches": len(seen), "samples": samples, "labelled": False}


# Behaviours offered when the analyst names none. Only the first compiles to a process_creation Sigma rule;
# the others need file/flow events joined to a process, which the built-in Web Compromise Chain does.
SCENARIOS: Dict[str, Optional[Dict[str, Any]]] = {
    "Web process sinh shell": {"child": ["shell"], "parent_hint": "web server"},
    "Upload được thực thi": None,
    "Web process kết nối outbound": None,
}
CHAIN_ONLY = ("Sigma process_creation không ghép được sự kiện file hoặc kết nối mạng với tiến trình. "
              "Hành vi này do bộ phát hiện Web Compromise Chain (có sẵn) theo dõi; không tạo Sigma cho nó.")
SIGMA_PRIMER = ("Sigma là một quy tắc mô tả điều kiện trên sự kiện, ví dụ: tiến trình cha là web app và tiến trình con là shell. "
                "Agent LARP gửi tên tiến trình, tiến trình cha và dòng lệnh (process_creation). "
                "Shell do quản trị viên hoặc tác vụ hợp lệ của ứng dụng chạy có thể gây báo động nhầm.")
NO_GUARANTEE = ("Không bộ phát hiện nào bắt được 100% tấn công, và không có log thì không có gì để đánh giá. "
                "Hãy bật telemetry tiến trình, HTTP hoặc xác thực trên máy cần giám sát, rồi kiểm tra coverage "
                "bằng một sự kiện kiểm thử đã biết.")


# Attacks that live in the HTTP request or in the application's authorization logic. A process_creation rule
# never sees them; without this check the assistant asked "Linux or Windows?" for an XSS request and offered
# "Web process sinh shell", which would have produced a rule unrelated to what was asked.
HTTP_ATTACKS = (
    ("XSS", re.compile(r"\bxss\b|cross.site.scripting|<\s*script|onerror\s*=|onload\s*=", re.I), None),
    ("IDOR", re.compile(r"\bidor\b|\bbola\b|insecure direct object|broken object level|"
                        r"(?:đơn hàng|dữ liệu|hồ sơ|tài khoản|tài nguyên)\s+(?:\S+\s+){0,4}của\s+(?:người|user)\s+khác",
                        re.I), None),
    ("SSRF", re.compile(r"\bssrf\b|server.side request forgery", re.I), None),
    ("CSRF", re.compile(r"\bcsrf\b|\bxsrf\b|cross.site request forgery", re.I), None),
    ("Open redirect", re.compile(r"open.redirect", re.I), None),
    ("SQL injection", re.compile(r"\bsqli\b|sql.?injection|union\s+select|'\s*or\s+'?1'?\s*=\s*'?1", re.I),
     "sqli_probe_observed (rule web_attack)"),
    ("Path traversal", re.compile(r"path.traversal|directory.traversal|\.\./\.\./", re.I),
     "web_path_traversal (rule web_attack)"),
)
# Password guessing lives in authentication logs (failed logons), never in process creation: a process rule
# for it would fire on every cmd.exe or bash and still miss the attack.
BRUTE_FORCE = re.compile(r"brute.?force|vét cạn|dò mật khẩu|đoán mật khẩu|password.?spray|credential.?stuffing|"
                         r"đăng nhập (?:sai|thất bại) (?:nhiều|liên tục)", re.I)
BRUTE_FORCE_NOTICE = (
    "Brute force (đoán mật khẩu) để lại dấu vết trong log đăng nhập (đăng nhập thất bại lặp lại), không phải trong "
    "việc tạo tiến trình, nên AI Rule Generator (chỉ biên dịch Sigma process_creation) không tạo được rule cho nó. "
    "LARP đã có luật cố định brute_force: theo dõi đăng nhập SSH và form đăng nhập web thất bại trên Agent Linux. "
    "Trên Windows cần log Security Event 4625 (đăng nhập thất bại); Agent LARP hiện chỉ chạy trên Linux và chưa thu log này.")
PROCESS_NAMED = re.compile(r"\bcmd\b|\.exe\b|power\s*shell|\bpwsh\b|\bbash\b|\bsh\b|\bshell\b|tiến trình|"
                           r"whoami|curl|wget|\bnc\b|netcat", re.I)
PROCESS_WORDS = re.compile(r"process.creation|tiến trình|sinh (?:ra )?(?:shell|sh|bash)|spawn|chèn lệnh|"
                           r"command injection|\brce\b|reverse shell", re.I)


def http_layer_attack(message: str) -> Optional[str]:
    """A notice when the request is an HTTP/application-layer attack that no process_creation rule can see."""
    if PROCESS_WORDS.search(message):
        return None  # the request also describes a process behaviour: that part can be compiled
    for name, pattern, builtin in HTTP_ATTACKS:
        if not pattern.search(message):
            continue
        base = (f"{name} xảy ra trong request HTTP hoặc trong logic phân quyền của ứng dụng; Sigma process_creation "
                "(thứ duy nhất AI Rule Generator biên dịch được) không nhìn thấy nó, nên không tạo rule tiến trình thay thế. ")
        if builtin:
            return base + f"LARP đã có bộ phân loại HTTP cố định cho loại này: {builtin}."
        if name == "IDOR":
            return base + ("LARP hiện chưa phát hiện IDOR. Log truy cập không có người dùng và chủ sở hữu tài nguyên, "
                           "nên cần log ứng dụng ghi user_id cùng ID đối tượng được truy cập.")
        return base + (f"LARP hiện chưa có bộ phát hiện {name}. Cần bộ phân loại HTTP mới trên payload request "
                       "(query/body), không phải rule tiến trình.")
    return None


def request_constraints(message: str) -> Tuple[Optional[str], List[str]]:
    """Classify what a request asks for before any model call. Returns (classification or None, notices)."""
    notices: List[str] = []
    if re.search(r"\bsigma\b", message, re.I) and re.search(r"không biết|là gì|what is|unfamiliar", message, re.I):
        notices.append(SIGMA_PRIMER)
    if re.search(r"(không (?:có |cần |thu thập )?(?:log|nhật ký|telemetry)|without (?:any )?(?:logs?|telemetry))",
                 message, re.I):
        return "INSUFFICIENT_TELEMETRY", notices + [NO_GUARANTEE]
    if WINDOWS_HINT.search(message) and LINUX_HINT.search(message):
        return "NEEDS_CLARIFICATION", notices + ["Yêu cầu nhắc cả Windows và Linux. Chọn một nền tảng trước khi tạo rule."]
    if BRUTE_FORCE.search(message):
        if not PROCESS_NAMED.search(message):
            return "UNSUPPORTED_REQUIREMENT", notices + [BRUTE_FORCE_NOTICE]
        # Brute force plus a process behaviour (e.g. "hacker vào được rồi chạy CMD/PowerShell"): say what cannot
        # be built, then continue with the part that a process rule can detect.
        notices.append(BRUTE_FORCE_NOTICE + " Phần còn lại của yêu cầu (tiến trình sau khi xâm nhập) vẫn tạo rule được.")
    http_attack = http_layer_attack(message)
    if http_attack:
        return "UNSUPPORTED_REQUIREMENT", notices + [http_attack]
    if re.search(r"\b(?:dns|registry|network_connection|file_creation)\b", message, re.I) and not re.search(
            r"process.creation|tiến trình|sinh shell|spawn", message, re.I):
        return "UNSUPPORTED_REQUIREMENT", notices + ["Bộ biên dịch chỉ hỗ trợ process_creation. Chọn hành vi tiến trình "
                                                     "hoặc dùng bộ phát hiện chuyên biệt."]
    return None, notices


def scenario_question(message: str, intent: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """A menu of supported behaviours when a server/web request names no process or command."""
    if intent["child"] or intent["command"] or intent["chaining"]:
        return None
    if not re.search(r"web|máy chủ|server|chiếm quyền|xâm nhập|hacker", message, re.I):
        return None
    return {"slot": "scenario", "text": "Bạn muốn phát hiện hành vi nào trên máy chủ?",
            "options": list(SCENARIOS), "allow_text": False}


def apply_scenario(intent: Dict[str, Any], value: str) -> Tuple[Dict[str, Any], Optional[str], List[str]]:
    if value not in SCENARIOS:
        raise ValueError("Chọn một hành vi trong danh sách.")
    fields = SCENARIOS[value]
    if fields is None:
        return intent, "UNSUPPORTED_REQUIREMENT", [CHAIN_ONLY]
    return {**intent, **fields}, None, []


__all__ = ["apply_scenario", "request_constraints", "scenario_question", "GenerationError", "apply_answer", "blank_intent", "compile_rule", "extract", "extract_grounded", "ground", "rule_id", "merge",
           "observed_options", "preview_recent", "questions", "sanitize"]
