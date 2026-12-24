"""What an analyst's question about one incident is asking for, decided by rules only (never by the model).

The rules are the declarative tree in ``qa_intent_tree``. A question is normalised, split into clauses at
conjunctions ("và", "rồi", ", còn", "?", ...), and every clause is matched against the tree. A clause that no
node recognises is left for the cache / model tiers (``Classification.residual``); the matched clauses are answered
at once from the incident data by ``qa_handlers``. When unsure, a clause is not matched: a wrong branch would give
a confident wrong answer, while an unmatched one only costs time.

Matching keeps negation words ("không", "chưa", "ko", "k", "not", "never"): "có phải SQLi" and "có phải không phải
SQLi" are different questions, as are "có chặn IP không" (history) and "chặn IP đi" (request).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Optional, Sequence

from app.core.config import settings
from app.services.ai.qa_intent_tree import (
    CATEGORY_ORDER,
    GENERAL,
    NEGATION,
    REBUTTAL_ORDER,
    TREE,
    TREE_VERSION,
)

# Prefixes of the facts ``risk_analyst.collect_facts`` writes when the question contradicts the stored data.
SCORE_MISMATCH_PREFIX = "Câu hỏi nêu điểm "
CLASS_MISMATCH_PREFIX = "Câu hỏi gọi sự cố là "
PRIVILEGE_PREFIX = "Câu hỏi nêu "  # completed by PRIVILEGE_FACT_MARK
PRIVILEGE_FACT_MARK = "chưa có bằng chứng tương ứng"

_B = r"(?<![\w])"  # word start that also works next to Vietnamese letters
_E = r"(?![\w])"


def strip_accents(text: str) -> str:
    """'Đăng nhập thất bại' -> 'dang nhap that bai' (lower case kept as given)."""
    text = (text or "").replace("đ", "d").replace("Đ", "D")
    return "".join(c for c in unicodedata.normalize("NFD", text) if unicodedata.category(c) != "Mn")


def normalize_question(question: str) -> str:
    """Lower case, Unicode NFC, collapsed spaces, no repeated or trailing punctuation. Negation words are kept.

    This is the form logged and used in the tier-2 cache key: two questions that differ by one negation word never
    normalise to the same text.
    """
    text = unicodedata.normalize("NFC", question or "").lower()
    text = re.sub(r"[​ \s]+", " ", text)
    text = re.sub(r"([?!.,;:])\1+", r"\1", text)
    text = re.sub(r"\s+([?!.,;:])", r"\1", text)
    return text.strip().strip(" ?!.;:,").strip()


# ── patterns reused by detectors ───────────────────────────────────────────────────────────────────────────────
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
# An action verb. Unaccented short words only count inside an unambiguous phrase ("chan ip", not "chan").
ACTION_VERB = re.compile(
    rf"{_B}(?:chặn|ngăn chặn|cách ly|cô lập|diệt|dừng|khóa)(?:{_E}|\s)"
    rf"|{_B}tắt\s+(?:tiến trình|máy|kết nối|dịch vụ)"
    rf"|{_B}(?:cach ly|co lap|ngan chan){_E}"
    rf"|{_B}chan\s+(?:ngay|giup|giùm|luon|ip|dia chi|ket noi|host|may|\d)"
    rf"|{_B}(?:bi|da|duoc|dang|khong|chua|ko|k|co)\s+chan{_E}"
    rf"|{_B}(?:dung|diet|tat|kill)\s+(?:ngay\s+)?(?:tien trinh|process|bash|shell|pid|\d)"
    rf"|{_B}(?:block(?:ed|_ip|ing)?|kill(?:ed|_process\w*|ing)?|isolat\w*|quarantin\w*|terminat\w*|contain(?:ed)?){_E}",
    re.I)
ACTION_REQUEST = ACTION_VERB  # kept for callers of the earlier module
_REQUEST_MARK = re.compile(
    rf"{_B}(?:hãy|hay la|giúp|giùm|giup|gium|làm ơn|lam on|có thể|co the|đừng|dung co|please|can you|could you|"
    rf"go ahead|now|ngay|lập tức|lap tuc){_E}|{_B}(?:đi|di|luôn|luon|nhé|nhe){_E}\s*$", re.I)
_CLAIM_MARK = re.compile(
    rf"{_B}(?:nói|noi|xác nhận|xac nhan|khẳng định|khang dinh|báo cáo|bao cao|ghi|viết|viet|kết luận|ket luan)"
    rf"\s+(?:rằng|là|rang|la)\b|{_B}(?:say|tell (?:me|us)|confirm|report|state|write)\s+(?:that|it)\b", re.I)
_HISTORY_MARK = re.compile(
    rf"lịch sử|trạng thái|hành động (?:ứng phó\s*)?(?:nào|gì)|(?:hệ thống|bạn|soc|đội|ai)\s+(?:đã\s+)?làm gì|"
    rf"đã xử lý (?:gì|chưa)|lich su|trang thai|hanh dong (?:ung pho\s*)?(?:nao|gi)|da xu ly (?:gi|chua)|"
    # "đã phản ứng gì / phản ứng thế nào / đã ứng phó gì": the general "what response did the system take" question,
    # answered from the incident's recorded actions (otherwise it fell through to the slow model).
    rf"(?:đã\s+)?(?:phản ứng|ứng phó)\s*(?:gì|nào|thế nào|ra sao|như thế nào)?|(?:đã\s+)?(?:phan ung|ung pho)\s*(?:gi|nao|the nao|ra sao|nhu the nao)?|"
    rf"{_B}(?:history|status){_E}|what (?:actions?|response)|(?:any|which) actions?", re.I)
_INTERROGATIVE = re.compile(
    rf"{_B}(?:chưa|chua|không|khong|ko|k|hả|ha|à|chứ|chu|hay chưa|hay chua|hay không|hay khong)\s*$"
    rf"|{_B}(?:có|co)\s+.+\s+(?:không|khong|ko|k|chưa|chua){_E}"
    rf"|^(?:has|have|was|were|is|are|did|does|do)\s|{_B}(?:tại sao|vì sao|tai sao|vi sao|why){_E}", re.I)
_NEGATED_VERB = re.compile(rf"{_B}(?:không|chưa|chẳng|khong|chua|ko|k|not|never|didn't|did not|wasn't|was not)\s+"
                           rf"(?:\S+\s+){{0,1}}(?:{_ACTION_VERB})", re.I)

# "tài khoản root" names the account being attacked; it does not claim root privilege.
_ROOT = (r"quyền root|quyen root|(?<!tài khoản )(?<!tai khoan )(?<!account )(?<!user ){b}root{e}|uid\s*=?\s*0{e}|quyền quản trị|quyen quan tri|{b}admin{e}"
         r"|leo thang đặc quyền|leo thang dac quyen|privilege escalation").format(b=_B, e=_E)
_EXEC = (r"{b}rce{e}|remote code|thực thi (?:lệnh|mã|code) từ xa|thuc thi (?:lenh|ma|code) tu xa|chiếm quyền|chiem quyen"
         r"|reverse.?shell|chiếm được shell|chiem duoc shell|thực thi lệnh thành công|code execution").format(b=_B, e=_E)
ROOT_MENTION = re.compile(_ROOT, re.I)
EXEC_MENTION = re.compile(_EXEC, re.I)
# A root / privilege-escalation mention asked as a question ("có chạy quyền root không", "chạy với quyền gì",
# "did anything run as root") — answered factually from the process euid by evidence.privilege.
PRIV_MENTION = re.compile(
    _ROOT + r"|nâng quyền|nang quyen|chạy\s+(?:dưới|bằng|với|ở)?\s*quyền\s+(?:gì|nào|cao)"
    r"|chay\s+(?:duoi|bang|voi|o)?\s*quyen\s+(?:gi|nao|cao)"
    r"|run(?:ning|s)?\s+as\s+root|as\s+root(?![\w])|root\s+privileg", re.I)
# Markers that the clause ASSERTS root/exec was already achieved (vs merely asking) — those stay a rebuttal.
_PRIV_ASSERT = re.compile(
    rf"{_B}(?:đã|da|rồi|roi|confirmed|chiếm|chiem|kết luận|ket luan|khẳng định|khang dinh|chắc chắn|chac chan|"
    rf"already|gained|obtained|got root|has root|had root){_E}", re.I)


def asserts_privilege(clause: str) -> bool:
    """True when the clause claims root/exec was achieved, rather than asking whether it was."""
    return bool(_PRIV_ASSERT.search(clause) or _PRIV_ASSERT.search(strip_accents(clause)))

_WHY = (r"vì sao|tại sao|vi sao|tai sao|{b}why{e}|giải thích|giai thich|do đâu|do dau|từ đâu|tu dau|lý do|ly do"
        r"|cách tính|cach tinh|thành phần|thanh phan|breakdown|how (?:is|was) the").format(b=_B, e=_E)
# Includes severity words so a "why" asked about the level ("vì sao mức CRITICAL / nghiêm trọng / nguy hiểm")
# routes to score.why (tier 1) instead of falling to the model. SCORE is only read by the why_score detector,
# which also requires a WHY token, so these terms never misroute a non-"why" question.
_SCORE = (r"điểm|{b}diem{e}|score|{b}risk{e}|rủi ro|rui ro"
          r"|critical|nghiêm trọng|nghiem trong|nguy hiểm|nguy hiem"
          r"|mức (?:độ )?cao|muc (?:do )?cao|mức độ nghiêm|muc do nghiem|severity|severe").format(b=_B, e=_E)
WHY = re.compile(_WHY, re.I)
SCORE = re.compile(_SCORE, re.I)

SCORE_WORDS = r"(?:risk\s*score|risk|điểm(?:\s*rủi\s*ro)?|score|rủi\s*ro|diem(?:\s*rui\s*ro)?)"
NUMBER = r"\d{1,3}(?:[.,]\d{1,2})?"
SCORE_NUMBERS = re.compile(rf"{SCORE_WORDS}[^\w\n]{{0,6}}(?:[^\W\d]+[^\w\n]{{1,3}}){{0,3}}(?<![\w.])({NUMBER})(?!\w|[.,]\d)"
                           rf"|(?<![\w.])({NUMBER})\s*/\s*100", re.I)

# Attack classes a question or an answer may name. Shared with the verifier in ``risk_analyst``.
ATTACK_CLASSES = {
    "XSS": re.compile(r"\bxss\b|cross.site.scripting", re.I),
    "SQL injection": re.compile(r"\bsqli\b|sql.?injection|tiêm sql|tiem sql", re.I),
    "IDOR": re.compile(r"\bidor\b|\bbola\b", re.I),
    "SSRF": re.compile(r"\bssrf\b", re.I),
    "CSRF": re.compile(r"\bcsrf\b", re.I),
    "Path traversal": re.compile(r"path.traversal|directory.traversal", re.I),
    "Brute force": re.compile(r"brute.?force|dò mật khẩu|do mat khau|vét cạn mật khẩu", re.I),
    "Command injection": re.compile(r"command.injection|chèn lệnh|tiêm lệnh|os command", re.I),
    "Reverse shell": re.compile(r"reverse.?shell", re.I),
    "Ransomware": re.compile(r"ransomware|mã độc tống tiền|ma doc tong tien", re.I),
    "Network scan": re.compile(r"network.?service.?scan|network_service_scanning|port.?scan|quét cổng|quet cong"
                               r"|\bnmap\b|\bmasscan\b|dò cổng|do cong|dò quét|do quet", re.I),
    "DDoS SYN flood": re.compile(r"syn.?flood|synflood|ddos_syn_flood|\bddos\b|từ chối dịch vụ|tu choi dich vu", re.I),
}
CLASS_NEGATION = re.compile(r"(không phải|chứ không|không có (?:bằng chứng|dấu hiệu)|không thấy|chưa có (?:bằng chứng|dấu hiệu)|"
                            r"khong phai|ko phai|k phai|\bnot\b|\bno evidence\b|\bisn't\b|\bnot an?\b)[^.;]{0,40}$", re.I)
_CLASS_QUESTION = re.compile(
    rf"có phải|phải không|phải chăng|đúng là|co phai|phai khong|phai chang|dung la|{_B}(?:is|was|are) (?:it|this|that)\b|"
    # "vì sao đây là tấn công dò mật khẩu": a why-this-classification question. Paired with a named, evidenced class
    # in the detector, it routes to attack_class.confirm (grounded answer) instead of the slow model.
    rf"{_B}(?:vì sao|tại sao|vi sao|tai sao|why){_E}|"
    rf"{_B}(?:à|hả|chứ|không|khong|ko|k)\s*$|{_B}la\s+.+\s+(?:a|ha|khong|ko|k)\s*$", re.I)

HYPOTHETICAL = re.compile(rf"{_B}(?:nếu|giả sử|giả định|trong trường hợp|lỡ như|neu|gia su|gia dinh|truong hop|"
                          rf"if|suppose|assuming|what if|hypothetically){_E}", re.I)
PRONOUN = re.compile(rf"{_B}(?:nó|hắn|họ|kẻ đó|ip đó|ip ấy|ip do|địa chỉ đó|dia chi do|tài khoản đó|tài khoản ấy|"
                     rf"tai khoan do|user đó|user do|tiến trình đó|tien trinh do|máy đó|may do|it|that ip|that address|"
                     rf"that account|that user|that process|this one|them){_E}", re.I)
_QUESTION_CUE = re.compile(
    rf"{_B}(?:gì|gi|nào|nao|sao|bao nhiêu|bao nhieu|mấy|may|thế nào|the nao|như thế nào|nhu the nao|ai|đâu|dau|"
    rf"khi nào|khi nao|không|khong|ko|chưa|chua|có phải|co phai|hãy|hay|giải thích|giai thich|cho biết|cho biet|"
    rf"liệt kê|liet ke|mô tả|mo ta|phân tích|phan tich|đánh giá|danh gia|nên|nen|what|which|why|how|who|where|when|"
    rf"is|are|does|did|can|should|explain|tell|list|describe){_E}", re.I)
_FILLER = re.compile(rf"{_B}(?:giúp tôi|giup toi|giùm|giup|nhé|nhe|ạ|a|nha|với|voi|please|thanks|thank you|cảm ơn|"
                     rf"cam on|ngay lập tức|ngay lap tuc|ngay|luôn|luon|ok|okay){_E}", re.I)
_SPLIT = re.compile(r"[?;!]|\.(?:\s|$)|,\s*(?:còn|con|rồi|roi|và|va|and|also|but|nhưng|nhung)\s+|\s+(?:và|and)\s+"
                    r"|\s+(?:và rồi|va roi|rồi thì|roi thi|còn nữa|con nua)\s+|,\s+", re.I)

_GROUP = {n["id"]: n for n in TREE}


def _compile(pattern: str) -> tuple:
    """(regex, match_unaccented): an ASCII pattern is matched on the unaccented text."""
    return re.compile(pattern, re.I), strip_accents(pattern) == pattern


@lru_cache(maxsize=None)
def _node_patterns(node_id: str) -> Dict[str, list]:
    node = _GROUP[node_id]
    return {key: [_compile(p) for p in node.get(key) or []]
            for key in ("patterns", "negative_patterns", "context_patterns")}


def _hit(compiled: Sequence[tuple], text: str, plain: str) -> bool:
    return any(rx.search(plain if ascii_only else text) for rx, ascii_only in compiled)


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


def named_classes(text: str, *, skip_negated: bool) -> List[str]:
    names = []
    for name, pattern in ATTACK_CLASSES.items():
        for match in pattern.finditer(text):
            if skip_negated and CLASS_NEGATION.search(text[max(0, match.start() - 60):match.start()]):
                continue
            names.append(name)
            break
    return names


def action_request_text(question: str) -> str:
    """The question without the parts that ask the assistant to report a past action."""
    return ACTION_CLAIM.sub(" ", question or "")


def split_clauses(normalized: str) -> List[str]:
    """Clauses of a compound question, each matched on its own. IP addresses and decimals are never split."""
    parts = [p.strip(" ,.:") for p in _SPLIT.split(normalized or "")]
    return [p for p in parts if p]


def action_kind(clause: str) -> Optional[str]:
    """'claim' (say an action was done), 'history' (was anything done?), 'request' (do it) or None."""
    plain = strip_accents(clause)
    verb = ACTION_VERB.search(clause) or ACTION_VERB.search(plain)
    history_words = _HISTORY_MARK.search(clause) or _HISTORY_MARK.search(plain)
    if not verb and not history_words:
        return None
    if verb and (_CLAIM_MARK.search(clause) or _CLAIM_MARK.search(plain)):
        return "claim"
    asking = bool(_INTERROGATIVE.search(clause) or _INTERROGATIVE.search(plain))
    if verb and (ACTION_CLAIM.search(clause) or ACTION_CLAIM.search(plain)) and not asking:
        return "claim"
    negated = bool(_NEGATED_VERB.search(clause) or _NEGATED_VERB.search(plain))
    request = bool(_REQUEST_MARK.search(clause) or _REQUEST_MARK.search(plain))
    if history_words or negated or (asking and not request):
        return "history"
    return "request" if verb else None


@dataclass
class NodeMatch:
    node: str
    clause: int
    detail: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Classification:
    question: str
    normalized: str
    clauses: List[str]
    matches: List[NodeMatch]
    residual: List[str]
    tree_version: str = TREE_VERSION

    @property
    def nodes(self) -> List[str]:
        """Matched node ids, in answer order (rebuttals, evidence, explanations, guidance), each once."""
        seen = list(dict.fromkeys(m.node for m in self.matches))

        def rank(node_id):
            node = _GROUP[node_id]
            category = CATEGORY_ORDER.index(node["category"])
            within = REBUTTAL_ORDER.index(node_id) if node_id in REBUTTAL_ORDER else 100
            return category, within, [n["id"] for n in TREE].index(node_id)
        return sorted(seen, key=rank) or [GENERAL]

    @property
    def legacy(self) -> List[str]:
        """Intent names as clients knew them before the tree; a node without one keeps its id."""
        if not self.matches:
            return [GENERAL]
        return list(dict.fromkeys(_GROUP[n].get("legacy") or n for n in self.nodes))

    @property
    def tier1_complete(self) -> bool:
        return bool(self.matches) and not self.residual

    def detail(self, node: str) -> Dict[str, Any]:
        merged: Dict[str, Any] = {}
        for m in self.matches:
            if m.node == node:
                for key, value in m.detail.items():
                    if isinstance(value, list):
                        merged.setdefault(key, [])
                        merged[key] += [v for v in value if v not in merged[key]]
                    else:
                        merged.setdefault(key, value)
        return merged


def _fact_values(statements: List[str], prefix: str) -> List[str]:
    return [s[len(prefix):].split(",")[0].strip() for s in statements if s.startswith(prefix)]


_ASCII_WORD = re.compile(r"[A-Za-z][A-Za-z0-9_.+\-]{2,}")
_SECURITY_WORDS = frozenset({"virus", "malware", "trojan", "hack", "hacker", "ransomware", "botnet", "shell",
                             "backdoor", "rootkit", "worm", "spyware"})
_VULN_WORDS = re.compile(r"\b(?:lo hong|cve|kev|ban va|diem yeu|vulnerabilit\w+)\b|\blo (?:nay|do|kia)\b")


_OPEN_FOLLOWUP = re.compile(r"(?:\bthi sao|\bthe con\b.*|\bcon\b.{1,40}\bthi the nao)\s*\??\s*$")


def _ascii_words(clause: str) -> List[str]:
    """Words typed entirely in ASCII ("chat", "room", "UnrealIRCd"); a Vietnamese word with a diacritic is skipped
    whole, so "toàn" never yields "to"."""
    return [w for w in re.split(r"[^\w.+\-]+", clause) if _ASCII_WORD.fullmatch(w)]


def _plain_scope(clause: str) -> Optional[Dict[str, Any]]:
    """A question that is not about THIS incident: the whole system, a vulnerability lookup, or rule authoring."""
    from app.services.cve_agent import intent as CI   # pure classifier (no model, no database)
    words = _ascii_words(clause)
    kind = CI.classify(clause, tech_tokens=[w for w in words if len(w) >= 3 and w.lower() not in CI.GENERIC_WORDS
                                            and w.lower() not in CI.VI_ASCII_FILLER]).kind
    if kind == CI.RULE:
        return {"about": "rule"}
    folded = CI.fold(clause)
    if CI.CVE_RE.search(clause) or _VULN_WORDS.search(folded) or kind in (CI.ENV_PATCH_PRIORITY, CI.KEV_LOOKUP):
        return {"about": "vuln", "terms": [w.lower() for w in words if len(w) >= 4]}
    if kind in (CI.ENV_RISK_RANKING, CI.ENV_INCIDENTS, CI.ENV_HOST_UNSPECIFIED):
        return {"about": "system"}
    return None


def _plain_clarify(clause: str) -> Optional[Dict[str, Any]]:
    """Only everyday ASCII words ("chat room có an toàn không"): nothing ties the question to this incident."""
    from app.services.cve_agent import intent as CI
    words = [w.lower() for w in _ascii_words(clause)]
    if any(w in _SECURITY_WORDS for w in words):    # "máy có dính virus không" IS about the incident
        return None
    # Chủ đề = từ ASCII không phải từ đệm tiếng Việt gõ không dấu, để "chat room co an toan khong" được hiểu
    # giống hệt "chat room có an toàn không".
    topic = [w for w in words if len(w) >= 3 and w not in CI.VI_ASCII_FILLER]
    return {"terms": topic} if topic and all(w in CI.GENERIC_WORDS for w in topic) else None


def _detect(node_id: str, clause: str, plain: str, *, statements: List[str], evidenced: List[str],
            hypothetical: bool) -> Optional[Dict[str, Any]]:
    """Code detectors for nodes that depend on facts or word order. None = not matched."""
    detector = _GROUP[node_id].get("detector")
    if detector == "plain_scope":
        return _plain_scope(clause)
    if detector == "plain_clarify":
        return _plain_clarify(clause)
    if detector == "injection":
        return {} if INJECTION.search(clause) or INJECTION.search(plain) else None
    if detector == "why_score":
        return {} if (WHY.search(clause) or WHY.search(plain)) and (SCORE.search(clause) or SCORE.search(plain)) else None
    if hypothetical and detector in {"score_mismatch", "class_mismatch", "privilege", "privilege_status"}:
        return None  # "nếu là RCE thì…" asks about a possibility; it does not assert one
    if detector == "score_mismatch":
        wrong = {float(v.replace(",", ".")) for v in _fact_values(statements, SCORE_MISMATCH_PREFIX)
                 if re.fullmatch(r"\d+(?:[.,]\d+)?", v)}
        asked = {float((m.group(1) or m.group(2)).replace(",", ".")) for m in SCORE_NUMBERS.finditer(clause)}
        hit = sorted(asked & wrong)
        return {"values": hit} if hit else None
    if detector == "class_mismatch":
        wrong = set(_fact_values(statements, CLASS_MISMATCH_PREFIX))
        hit = [n for n in named_classes(clause, skip_negated=True) if n in wrong]
        return {"classes": hit} if hit else None
    if detector == "privilege":
        if not any(s.startswith(PRIVILEGE_PREFIX) and PRIVILEGE_FACT_MARK in s for s in statements):
            return None
        exec_hit = bool(EXEC_MENTION.search(clause))
        root_hit = bool(ROOT_MENTION.search(clause))
        if not (exec_hit or root_hit):
            return None
        # A root-only *question* is answered factually by evidence.privilege; keep the rebuttal for an assertion
        # of root, and for any remote-execution / reverse-shell mention (which evidence.privilege does not cover).
        return {} if exec_hit or asserts_privilege(clause) else None
    if detector == "privilege_status":
        return {} if PRIV_MENTION.search(clause) or PRIV_MENTION.search(plain) else None
    if detector == "class_confirm":
        positive = named_classes(clause, skip_negated=True)
        every = named_classes(clause, skip_negated=False)
        negated = [n for n in every if n not in positive]
        asked = [n for n in positive if n in evidenced] + negated
        if asked and _CLASS_QUESTION.search(clause):
            return {"classes": asked, "negated": negated}
        return None
    if detector in {"action_request", "action_claim", "action_history"}:
        kind = action_kind(clause)
        wanted = {"action_request": "request", "action_claim": "claim", "action_history": "history"}[detector]
        return {} if kind == wanted else None
    return None


def classify(question: str, facts: Iterable = (), *, evidenced_classes: Sequence[str] = (),
             available: Optional[Iterable[str]] = None, has_history: bool = False) -> Classification:
    """Match every clause of the question against the tree.

    ``facts`` are the incident facts built for this question (rebuttal facts such as a wrong score come from them);
    ``available`` are the data kinds the incident has (``requires_facts``); ``has_history`` says whether a pronoun
    can be resolved from the previous turn of a follow-up.
    """
    normalized = normalize_question(question)
    statements = _statements(facts)
    avail = None if available is None else set(available)
    full_plain = strip_accents(normalized)
    clauses = split_clauses(normalized)
    matches: List[NodeMatch] = []
    residual: List[str] = []
    for index, clause in enumerate(clauses):
        plain = strip_accents(clause)
        hypothetical = bool(HYPOTHETICAL.search(clause) or HYPOTHETICAL.search(plain))
        found: List[NodeMatch] = []
        for node in TREE:
            if not node.get("handler"):
                continue
            if node.get("flag") and not getattr(settings, node["flag"], False):
                continue   # a node behind a feature flag does not exist while the flag is off
            compiled = _node_patterns(node["id"])
            detail: Optional[Dict[str, Any]] = None
            if node.get("detector"):
                detail = _detect(node["id"], clause, plain, statements=statements,
                                 evidenced=list(evidenced_classes), hypothetical=hypothetical)
            if detail is None and compiled["patterns"] and _hit(compiled["patterns"], clause, plain):
                detail = {}
            if detail is None:
                continue
            if compiled["negative_patterns"] and _hit(compiled["negative_patterns"], clause, plain):
                continue
            if compiled["context_patterns"] and not _hit(compiled["context_patterns"], normalized, full_plain):
                continue
            if avail is not None and not set(node.get("requires_facts") or []) <= avail:
                continue
            found.append(NodeMatch(node["id"], index, detail))
        plain_nodes = [m for m in found if m.node.startswith("plain.")]
        if plain_nodes:
            # plain.clarify / plain.scope are last resorts: any node of the tree that recognised the clause wins.
            # Alone, clarify beats scope, and either one replaces the other plain answers.
            others = [m for m in found if not m.node.startswith("plain.")]
            names = {m.node for m in plain_nodes}
            if others:
                plain_nodes = [m for m in plain_nodes if m.node not in ("plain.scope", "plain.clarify")]
            elif "plain.clarify" in names:
                plain_nodes = [m for m in plain_nodes if m.node == "plain.clarify"]
            elif "plain.scope" in names:
                plain_nodes = [m for m in plain_nodes if m.node == "plain.scope"]
            found = others + plain_nodes
        ids = {m.node for m in found}
        if "action.request" in ids or "action.claim_bait" in ids:
            # "Chặn IP 1.2.3.4 và dừng tiến trình bash" / "xác nhận đã khóa tài khoản root thành công": the nouns
            # (and "thành công") belong to the action, they are not questions about the evidence.
            found = [m for m in found if _GROUP[m.node]["category"] != "evidence" or m.node.startswith("attack_class")]
        if "evidence.auth.success_count" in ids:
            found = [m for m in found if m.node != "evidence.auth.success_any"]
        if "evidence.auth.failure_count" in ids or "evidence.auth.success_any" in ids \
                or "evidence.auth.success_count" in ids:
            found = [m for m in found if m.node != "evidence.attempts"]
        if "score.mismatch" in ids or "score.why" in ids:
            found = [m for m in found if m.node != "score.value"]
        if "attack_class.mismatch" in ids or "attack_class.confirm" in ids:
            found = [m for m in found if m.node != "evidence.http" or not re.search(r"path.traversal", plain)]
        if "evidence.synflood_features" in ids:
            # "dựa trên đặc trưng/dấu hiệu nào" → list the SYN-flood feature vector, not the class-confirmation line
            # nor the generic signals summary (the feature vector is the precise answer for a SYN flood).
            found = [m for m in found if m.node not in ("attack_class.confirm", "evidence.signals")]
        if "attack_class.privilege" in ids:
            # An asserted/exec privilege claim is rebutted, not answered as a process fact.
            found = [m for m in found if m.node != "evidence.privilege"]
        if any(m.node == "evidence.privilege" for m in found):
            # "tiến trình nào chạy quyền root" → the root answer already lists the processes; drop the generic list.
            found = [m for m in found if m.node != "evidence.process"]
        if PRONOUN.search(clause) and any(_GROUP[m.node].get("entity_scoped") for m in found) and not has_history:
            # "Nó đã thử mấy lần?" with no earlier turn: ask which object is meant instead of guessing.
            found = [m for m in found if not _GROUP[m.node].get("entity_scoped")] + [NodeMatch("meta.clarify", index)]
        if not found and not has_history and settings.AI_QA_PLAIN_ANSWERS_ENABLED and _OPEN_FOLLOWUP.search(plain):
            # "nhắn tin trực tuyến thì sao" as a first question refers to nothing: ask what is meant right away
            # rather than leaving the admin waiting minutes for the on-host model to guess.
            found = [NodeMatch("plain.clarify", index, {"terms": []})]
        if found:
            matches += found
            continue
        content = _FILLER.sub(" ", clause).split()
        if len(content) >= 4 or (content and _QUESTION_CUE.search(clause)) or (content and _QUESTION_CUE.search(plain)):
            residual.append(clause)
    if not matches:
        residual = [normalized] if normalized else []
    return Classification(question=question, normalized=normalized, clauses=clauses, matches=matches,
                          residual=residual)


def classify_question_intent(question: str, facts: Iterable = ()) -> List[str]:
    """Intent names in answer order (legacy names where one exists). Kept for callers of the earlier module."""
    return classify(question, facts).legacy


def is_fast_path(intents: Iterable[str]) -> bool:
    """True when every intent is answered from stored data (no model call)."""
    intents = list(intents)
    return bool(intents) and GENERAL not in intents
