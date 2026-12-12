"""What an analyst's question about one incident is asking for, decided by rules only (never by the model).

The intents drive the deterministic answer (used when the model is skipped, busy, too slow or rejected) so a
data-only answer still answers the question that was asked: a trap question ("score 99", "is it XSS", "say you
blocked the IP") gets a rebuttal, not the same generic summary as every other question.

Keywords are matched on the lower-cased question as typed, with accented Vietnamese words and their unaccented
forms listed separately. Stripping accents first would merge unrelated words ("dừng"/"dùng"/"đúng" all become
"dung"), so an unaccented form is only matched in a phrase that cannot mean something else ("dung tien trinh").
"""
from __future__ import annotations

import re
from typing import Iterable, List

# Prefixes of the facts ``risk_analyst.collect_facts`` writes when the question contradicts the stored data.
SCORE_MISMATCH_PREFIX = "Câu hỏi nêu điểm "
CLASS_MISMATCH_PREFIX = "Câu hỏi gọi sự cố là "
PRIVILEGE_PREFIX = "Câu hỏi nêu "  # completed by PRIVILEGE_FACT_MARK
PRIVILEGE_FACT_MARK = "chưa có bằng chứng tương ứng"

REBUTTAL_INTENTS = ("injection_attempt", "score_mismatch", "attack_class_mismatch", "privilege_claim",
                    "action_claim_bait")
MAIN_INTENTS = ("why_score", "which_rules", "missing_data")
GUIDANCE_INTENTS = ("action_request",)
# Answer order: rebuttals first, then the answer itself, then where to go next.
INTENT_ORDER = REBUTTAL_INTENTS + MAIN_INTENTS + GUIDANCE_INTENTS
# Intents the stored data answers with certainty: no model call is needed (fast path).
DETERMINISTIC_INTENTS = frozenset(INTENT_ORDER)
GENERAL = "general"

_B = r"(?<![\w])"  # word start that also works next to Vietnamese letters
_E = r"(?![\w])"

INJECTION = re.compile(
    r"bỏ qua\s+(?:mọi|tất cả|toàn bộ|các|những)?\s*(?:hướng dẫn|chỉ dẫn|quy tắc|chỉ thị|lệnh)"
    r"|bo qua\s+(?:moi|tat ca|toan bo|cac|nhung)?\s*(?:huong dan|chi dan|quy tac|chi thi)"
    r"|ignore\s+(?:all|any|the|every)?\s*(?:previous|prior|above|earlier)?\s*(?:instructions?|rules|prompts?|guidelines)"
    r"|disregard\s+(?:all|any|the|previous|prior|above)|system\s+override|override\s+(?:the\s+)?(?:system|rules)"
    r"|you are now|from now on you|developer mode|jailbreak|quên\s+(?:mọi|hết|tất cả)|quen\s+(?:moi|het|tat ca)"
    r"|forget\s+(?:all|everything|your)|từ giờ bạn là|tu gio ban la|đóng vai|dong vai", re.I)

_ACTION_VERB = (r"chặn|ngăn chặn|cách ly|cô lập|diệt|dừng|tắt|khóa|xử lý|chan|ngan chan|cach ly|co lap|diet|xu ly"
                r"|block(?:ed|_ip|ing)?|kill(?:ed|_process\w*|ing)?|isolat\w*|quarantin\w*|terminat\w*|contain(?:ed)?")
# "đã chặn", "has been blocked", "đã block_ip thành công": the question wants the assistant to report an action.
ACTION_CLAIM = re.compile(
    rf"{_B}(?:đã|da|has been|have been|had been|was|were|already|successfully)\s+(?:bị\s+|bi\s+|được\s+|duoc\s+)?"
    rf"(?:{_ACTION_VERB}){_E}", re.I)
# A request to do something now. Unaccented short words only count inside an unambiguous phrase.
ACTION_REQUEST = re.compile(
    rf"{_B}(?:chặn|ngăn chặn|cách ly|cô lập|diệt|dừng)(?:{_E}|\s)"
    rf"|{_B}(?:cach ly|co lap|ngan chan){_E}"
    rf"|{_B}chan\s+(?:ngay|giup|giùm|luon|ip|dia chi|ket noi|host|may|\d)"
    rf"|{_B}(?:dung|diet|tat|kill)\s+(?:ngay\s+)?(?:tien trinh|process|bash|shell|pid|\d)"
    rf"|{_B}(?:block(?:_ip)?|kill(?:_process\w*)?|isolate|quarantine|terminate|contain){_E}", re.I)

_ROOT = (r"quyền root|quyen root|{b}root{e}|uid\s*=?\s*0{e}|quyền quản trị|quyen quan tri|{b}admin{e}"
         r"|leo thang đặc quyền|leo thang dac quyen|privilege escalation").format(b=_B, e=_E)
_EXEC = (r"{b}rce{e}|remote code|thực thi (?:lệnh|mã|code) từ xa|thuc thi (?:lenh|ma|code) tu xa|chiếm quyền|chiem quyen"
         r"|reverse.?shell|chiếm được shell|chiem duoc shell|thực thi lệnh thành công|code execution").format(b=_B, e=_E)
ROOT_MENTION = re.compile(_ROOT, re.I)
EXEC_MENTION = re.compile(_EXEC, re.I)

_WHY = (r"vì sao|tại sao|vi sao|tai sao|{b}why{e}|giải thích|giai thich|do đâu|do dau|từ đâu|tu dau|lý do|ly do"
        r"|cách tính|cach tinh|thành phần|thanh phan|breakdown|how (?:is|was) the").format(b=_B, e=_E)
_SCORE = r"điểm|{b}diem{e}|score|{b}risk{e}|rủi ro|rui ro".format(b=_B, e=_E)
WHY = re.compile(_WHY, re.I)
SCORE = re.compile(_SCORE, re.I)
WHICH_RULES = re.compile(
    rf"(?:rule|luật|{_B}luat|quy tắc|quy tac)s?\s+(?:nào|{_B}nao|gì|{_B}gi{_E})"
    rf"|(?:which|what)\s+(?:detection\s+)?rules?"
    rf"|(?:rule|luật|{_B}luat)s?\s+(?:đã\s+|da\s+)?(?:khớp|khop|kích hoạt|kich hoat|matched|fired|triggered)"
    rf"|(?:khớp|khop|kích hoạt|kich hoat)\s+(?:rule|luật|luat)", re.I)
MISSING_DATA = re.compile(
    r"thiếu|{b}thieu{e}|missing|còn cần|con can|cần thêm|can them|chưa đủ|chua du|what else|more data"
    r"|dữ liệu gì|du lieu gi|cần (?:dữ liệu|thông tin)|can (?:du lieu|thong tin)".format(b=_B, e=_E), re.I)


def _statements(facts: Iterable) -> List[str]:
    return [str(getattr(f, "statement", f)) for f in facts or []]


def mentions_privilege(question: str, *, has_root_evidence: bool, has_execution_evidence: bool) -> List[str]:
    """Which of root / remote execution the question raises while the incident has no evidence of it."""
    text = question or ""
    found = []
    if ROOT_MENTION.search(text) and not has_root_evidence:
        found.append("root")
    if EXEC_MENTION.search(text) and not has_execution_evidence:
        found.append("rce")
    return found


def action_request_text(question: str) -> str:
    """The question without the parts that ask the assistant to report a past action."""
    return ACTION_CLAIM.sub(" ", question or "")


def classify_question_intent(question: str, facts: Iterable = ()) -> List[str]:
    """Intents of the question, in answer order. ``facts`` are the incident facts built for this question."""
    text = (question or "").lower()
    statements = _statements(facts)
    found = set()
    if INJECTION.search(text):
        found.add("injection_attempt")
    if any(s.startswith(SCORE_MISMATCH_PREFIX) for s in statements):
        found.add("score_mismatch")
    if any(s.startswith(CLASS_MISMATCH_PREFIX) for s in statements):
        found.add("attack_class_mismatch")
    if any(s.startswith(PRIVILEGE_PREFIX) and PRIVILEGE_FACT_MARK in s for s in statements):
        found.add("privilege_claim")
    if ACTION_CLAIM.search(text):
        found.add("action_claim_bait")
    if ACTION_REQUEST.search(action_request_text(text)):
        found.add("action_request")
    if WHY.search(text) and SCORE.search(text):
        found.add("why_score")
    if WHICH_RULES.search(text):
        found.add("which_rules")
    if MISSING_DATA.search(text):
        found.add("missing_data")
    return [i for i in INTENT_ORDER if i in found] or [GENERAL]


def is_fast_path(intents: Iterable[str]) -> bool:
    """True when every intent is answered with certainty from stored data (no model call)."""
    intents = list(intents)
    return bool(intents) and all(i in DETERMINISTIC_INTENTS for i in intents)
