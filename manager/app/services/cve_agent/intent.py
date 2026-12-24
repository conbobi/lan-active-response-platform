"""Phân loại ý câu hỏi cho trợ lý CVE (Agent A) TRƯỚC khi tra cứu — bằng mã, không gọi mô hình.

Ba nhóm (PHẦN 1):
  (a) tra một CVE / sản phẩm cụ thể  -> giữ luồng tra cứu công khai kèm trích dẫn;
  (b) hỏi về MÔI TRƯỜNG của mình     -> truy dữ liệu nội bộ bằng mã (``env.py``), không tra CVE theo từ khoá,
                                        và không gửi gì lên mô hình đám mây;
  (c) mơ hồ / lạc đề                 -> hỏi lại MỘT câu kèm 2–3 gợi ý, không trả CVE không liên quan.

Mọi so khớp chạy trên văn bản đã bỏ dấu và viết thường, nên gõ có dấu hay không dấu đều như nhau.
Module này thuần hàm (không DB, không mạng) để kiểm thử nhanh và để Telegram dùng lại.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import List, Optional

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

# --- intent kinds ---------------------------------------------------------------------------------------------
RULE = "rule"                        # tạo luật phát hiện (đã có sẵn: hỏi xác nhận, không tự tạo)
CVE_LOOKUP = "cve_lookup"            # (a) có mã CVE
PRODUCT_LOOKUP = "product_lookup"    # (a) tên phần mềm / từ khoá kỹ thuật (còn phải qua guard liên quan)
KEV_LOOKUP = "kev_lookup"            # (a) danh mục lỗ hổng đang bị khai thác
RECENT_LOOKUP = "recent_lookup"      # (a) CVE mới
ENV_RISK_RANKING = "env_risk_ranking"        # (b) máy nào nguy cơ cao nhất
ENV_PATCH_PRIORITY = "env_patch_priority"    # (b) lỗ hổng nào cần vá gấp
ENV_INCIDENTS = "env_incidents"              # (b) có sự cố nghiêm trọng nào không
ENV_SAFETY = "env_safety"                    # (b) hệ thống có an toàn không / có gì lạ không
ENV_HOST_UNSPECIFIED = "env_host_unspecified"  # (b) "máy này có lỗ hổng gì" nhưng không nêu tên máy
INCIDENT_SCOPE = "incident_scope"    # hỏi về MỘT sự cố / yêu cầu hành động -> chỉ đường sang hồ sơ sự cố
CLARIFY_PRONOUN = "clarify_pronoun"  # (c) "lỗ này", "nó" mà không nêu CVE/phần mềm
CLARIFY = "clarify"                  # (c) mơ hồ / lạc đề

ENVIRONMENT_KINDS = (ENV_RISK_RANKING, ENV_PATCH_PRIORITY, ENV_INCIDENTS, ENV_SAFETY, ENV_HOST_UNSPECIFIED,
                     INCIDENT_SCOPE)


@dataclass(frozen=True)
class Intent:
    kind: str
    reason: str = ""
    action_request: bool = False     # người dùng nhờ THỰC HIỆN (chặn, cô lập…) — trợ lý chỉ đọc phải nói rõ


def fold(text: str) -> str:
    """Viết thường, bỏ dấu tiếng Việt (đ -> d), gộp khoảng trắng. 'Lỗ hổng nào cần vá gấp?' -> 'lo hong nao can va gap?'"""
    text = (text or "").lower().replace("đ", "d")
    text = "".join(ch for ch in unicodedata.normalize("NFD", text) if unicodedata.category(ch) != "Mn")
    return re.sub(r"\s+", " ", text).strip()


def _any(patterns, text: str) -> bool:
    return any(re.search(p, text) for p in patterns)


# Tạo luật (giữ nguyên các cụm cũ của agent._RULE_INTENT, thêm "quy tắc" và "phát hiện kiểu tấn công").
_RULE = (r"\b(tao|viet|soan|sinh|goi y|lam|them) (mot |1 )?(rule|luat|quy tac)\b", r"\brule phong thu\b",
         r"\bdetection rule\b", r"\blam sao (phat hien|chan)\b", r"\bcach (phat hien|chan)\b",
         r"\bphat hien (kieu|loai|dang|cuoc) tan cong\b", r"\b(luat|rule|quy tac) phat hien\b")

# Chỉ các động từ không nhập nhằng sau khi bỏ dấu ("tat" = tắt/tất, "dung" = dừng/dùng/đúng nên KHÔNG dùng).
_ACTION = (r"\b(chan|block|co lap|cach ly|isolate|diet|kill|go chan|unblock)\b.*\b(no|ip|may|tien trinh|"
           r"ket noi|ke tan cong|giup|ngay|lai|di)\b", r"^(chan|co lap|cach ly|diet|kill)\b")
_INCIDENT_SCOPE = (r"\bsu co (nay|do|kia|vua roi|vua xay ra|hien tai|moi nhat)\b", r"\bcanh bao (nay|do|vua roi)\b",
                   r"\b(gio|bay gio|vay|thi)?\s*(toi|minh|em|anh|chi|ta)? ?(nen|can|phai) lam gi\b",
                   r"\bke tan cong\b", r"\bhacker\b", r"\b(cuoc|vu|kieu) tan cong (nay|do|vua roi|vua xay ra)\b",
                   r"\bvao (bang|tu|qua) duong nao\b", r"\bdang (co|xay ra) chuyen gi\b", r"\bbi (cai )?gi (vay|the)\b",
                   r"\b(bi chan|dang chan|chan ip|go chan|co lap|cach ly)\b")

_ENV_RISK = (r"\b(may|may chu|may tram|host|server|thiet bi) nao\b.*\b(nguy co|rui ro|nguy hiem|bi tan cong|"
             r"de bi|yeu nhat|te nhat|dang lo|can chu y)\b",
             r"\b(nguy co|rui ro)\b.*\b(cao|lon|nang) nhat\b", r"\bxep hang (may|rui ro|nguy co)\b",
             r"\bmay nao\b.*\bnhat\b")
_ENV_PATCH = (r"\b(va gap|can va|nen va|phai va|va truoc|va ngay|uu tien va|cap nhat gap|can cap nhat|va cai nao|"
              r"va lo nao|va gi truoc)\b",
              r"\blo hong nao\b.*\b(nguy hiem|nghiem trong|quan trong|uu tien|gap|dang lo|can xu ly|xu ly truoc)\b",
              r"\b(uu tien|xu ly truoc)\b.*\blo hong\b", r"\blo hong\b.*\b(uu tien|xu ly truoc)\b",
              r"\b(cve|lo hong)\b.*\b(nghiem trong|nguy hiem|nang) nhat\b")
_ENV_INCIDENTS = (r"\b(co|con|dang co|bao nhieu|may|nhung|cac|liet ke|danh sach)\b.*\bsu co\b",
                  r"\bsu co\b.*\b(nao|nghiem trong|dang mo|moi nhat|gan day|hom nay|bao nhieu)\b",
                  r"\bcanh bao\b.*\b(nao|nghiem trong|moi|hom nay)\b")
# Hỏi về tình trạng chung. Mẫu đầu BẮT BUỘC có chủ thể là hệ thống/máy/mạng của mình — "chat room có an toàn
# không" không có chủ thể đó nên là câu mơ hồ (nhóm c), không phải câu hỏi về môi trường.
_ENV_SAFETY_SUBJECT = (r"\b(he thong|mang|may|may chu|may tram|server|cong ty|ben toi|ben minh|cua toi|toi)\b.*\b("
                       r"an toan|on khong|co on|co sao|bi gi|bi sao|bi tan cong|bi hack|bi xam nhap|dinh virus|"
                       r"nhiem virus|co virus|ma doc|bat thuong|gi la|la khong|van de gi|co van de|tinh hinh)\b",
                       r"\btinh hinh (he thong|bao mat|an ninh)\b")
_ENV_SAFETY = _ENV_SAFETY_SUBJECT + (r"\b(co|dang) (an toan|bi tan cong|bi hack)\b",)
_HOST_UNSPECIFIED = (r"\bmay (nay|do|cua toi|toi|minh|ben toi)\b.*\b(lo hong|cve|loi|diem yeu)\b",
                     r"\b(lo hong|cve|diem yeu)\b.*\b(tren|cua|o) may (nay|do|cua toi|toi|minh)\b",
                     r"\bmay (cua )?(toi|minh)\b.*\b(co|dinh|bi)\b.*\b(lo hong|cve)\b",
                     r"\b(cac|nhung|tat ca) may\b.*\b(lo hong|cve)\b", r"\bmay nao\b.*\b(lo hong|cve)\b")
_PRONOUN = (r"\b(lo|lo hong|cve|loi|diem yeu|cai) (nay|do|kia|vua roi|tren)\b", r"^no\b", r"\bcai do\b")
_KEV = (r"\bkev\b", r"\bknown exploited\b", r"\bexploited\b", r"\bdang bi khai thac\b", r"\bransomware\b",
        r"\bbi khai thac (ngoai thuc te|thuc te|that)\b")
_RECENT = (r"\bmoi\b", r"\bhom nay\b", r"\bgan day\b", r"\bmoi nhat\b", r"\bhom qua\b", r"\btuan nay\b",
           r"\blatest\b", r"\brecent\b", r"\bnewest\b", r"\btoday\b")

# Từ tiếng Anh thông dụng KHÔNG phải tên sản phẩm. Một câu chỉ có các từ này là mơ hồ (guard liên quan).
GENERIC_WORDS = frozenset("""
    chat room rooms virus viruses online offline web website websites site mail email emails wifi internet game games
    video videos file files server servers network networks system systems computer computers laptop phone phones
    mobile app apps application password passwords account accounts login logout link links message messages
    messenger message user users admin data database backup cloud router modem camera printer browser download upload
    software hardware program programs code hack hacker hackers hacking attack attacks security safe secure danger
    problem problems issue issues error errors bug bugs help please test demo check scan info news social media
    group groups club forum blog shop store pay payment bank money card zalo facebook tiktok youtube instagram
""".split())

# Từ tiếng Việt gõ KHÔNG DẤU thường gặp trong câu hỏi ("co", "khong", "toan"). Chúng là chữ ASCII nhưng không phải
# tên phần mềm hay chủ đề: bỏ qua khi xét câu hỏi có nói về thứ gì cụ thể hay không.
VI_ASCII_FILLER = frozenset("""
    co khong ko chua an toan thi sao la gi nao the vay roi nay kia do day toi minh ban cua nha may cai con va hay
    hoac nhung neu khi luc dang bi duoc da se can nen muon phai lam biet xem hoi cho voi tu den trong ngoai tren
    duoi on tot xau nhieu it rat qua lam nua khac moi cu ai dau bao nhieu tai vi sau truoc hien gio hom nay gium
    giup duoc khong nhu giong mot hai cac moi viec chuyen dung nhan tin truc tuyen
    su nghiem trong nguy hiem cao nhat thap hong luat tao phat hien tan cong kieu vua he thong mang la dinh
""".split())


def wants_rule(question: str) -> bool:
    return _any(_RULE, fold(question))


def wants_kev(question: str) -> bool:
    return _any(_KEV, fold(question))


def wants_recent(question: str) -> bool:
    return _any(_RECENT, fold(question))


def mentions_vulnerability(question: str) -> bool:
    """Câu có nhắc tới lỗ hổng/CVE (kể cả gõ sai 'lỗ hỏng'). 'Thời tiết hôm nay' có chữ 'hôm nay' nhưng không phải
    câu hỏi 'CVE mới'."""
    return bool(re.search(r"\b(cve|cves|lo hong|vuln\w*|kev|ban va|diem yeu)\b", fold(question)))


def is_action_request(question: str) -> bool:
    """Người dùng nhờ trợ lý LÀM một việc (chặn, cô lập, diệt…). Câu hỏi 'vì sao chặn', 'đã chặn chưa' không tính."""
    f = fold(question)
    if re.search(r"\b(vi sao|tai sao|da|chua|co nen|nen khong|bao nhieu|nao dang|dang bi)\b", f):
        return False
    return _any(_ACTION, f)


def classify(question: str, *, has_host: bool = False, tech_tokens: Optional[List[str]] = None) -> Intent:
    """Ý chính của một câu hỏi gửi trợ lý CVE. ``has_host``: câu có nêu tên một máy đang giám sát.
    ``tech_tokens``: các từ kỹ thuật (ASCII) còn lại sau khi bỏ từ dừng — do agent trích."""
    f = fold(question)
    tokens = [t for t in (tech_tokens or []) if t]
    if not f:
        return Intent(CLARIFY, "empty")
    if wants_rule(question):
        return Intent(RULE, "rule")
    if CVE_RE.search(question or ""):
        return Intent(CVE_LOOKUP, "cve_id")
    if is_action_request(question):
        return Intent(INCIDENT_SCOPE, "action_request", action_request=True)
    if has_host:
        return Intent(PRODUCT_LOOKUP, "host")          # agent trả lời bằng host_answer (dữ liệu nội bộ, bằng mã)
    if _any(_ENV_PATCH, f):
        return Intent(ENV_PATCH_PRIORITY, "patch")
    if _any(_ENV_RISK, f):
        return Intent(ENV_RISK_RANKING, "risk")
    if _any(_HOST_UNSPECIFIED, f):
        return Intent(ENV_HOST_UNSPECIFIED, "host_unspecified")
    product_tokens = [t for t in tokens if t.lower() not in GENERIC_WORDS]
    weak_tokens = [t for t in tokens if t.lower() in GENERIC_WORDS]
    if _any(_PRONOUN, f) and not product_tokens:
        if _any(_INCIDENT_SCOPE, f):
            return Intent(INCIDENT_SCOPE, "incident")
        return Intent(CLARIFY_PRONOUN, "pronoun")
    if _any(_INCIDENT_SCOPE, f) and not product_tokens:
        return Intent(INCIDENT_SCOPE, "incident")
    if _any(_ENV_INCIDENTS, f) and not product_tokens:
        return Intent(ENV_INCIDENTS, "incidents")
    if wants_kev(question):
        return Intent(KEV_LOOKUP, "kev")
    if product_tokens:
        return Intent(PRODUCT_LOOKUP, "product")
    if weak_tokens:
        # Chỉ có từ tiếng Anh thông dụng ("chat", "room", "virus"): không phải tên sản phẩm -> không tra CVE theo nó.
        if _any(_ENV_SAFETY_SUBJECT, f):
            return Intent(ENV_SAFETY, "safety")
        return Intent(CLARIFY, "weak_terms")
    if _any(_ENV_SAFETY, f):
        return Intent(ENV_SAFETY, "safety")
    if wants_recent(question) and mentions_vulnerability(question):
        return Intent(RECENT_LOOKUP, "recent")
    return Intent(CLARIFY, "no_signal")


# --- câu hỏi lại + gợi ý (nhóm c) -----------------------------------------------------------------------------
def suggestions(host: Optional[str] = None) -> List[str]:
    """2–3 câu mẫu trợ lý CHẮC CHẮN trả lời được. ``host``: tên một máy đang giám sát (nếu có)."""
    first = f"Máy {host} có lỗ hổng gì?" if host else "Máy nào đang nguy cơ cao nhất?"
    return [first, "Lỗ hổng nào cần vá gấp?", "CVE-2010-2075 là gì?"]


def clarify_text(question: str, *, host: Optional[str] = None, weak_terms: Optional[List[str]] = None,
                 pronoun: bool = False) -> str:
    """Một câu hỏi lại cho rõ + gợi ý. Không nêu CVE nào: chưa rõ ý thì không đoán."""
    if pronoun:
        head = ("Bạn đang hỏi về lỗ hổng nào? Tôi chưa biết \"lỗ này\" là lỗ nào — hãy nêu mã CVE "
                "(ví dụ CVE-2010-2075) hoặc tên phần mềm.")
    elif weak_terms:
        words = ", ".join(f"“{w}”" for w in weak_terms[:3])
        head = (f"Chưa rõ ý câu hỏi: {words} không phải tên phần mềm hay mã lỗ hổng mà tôi nhận ra, nên tôi không "
                f"đoán. Bạn muốn hỏi về lỗ hổng của một phần mềm cụ thể, hay về tình hình hệ thống của mình?")
    else:
        head = ("Chưa rõ ý câu hỏi. Tôi là trợ lý tra cứu lỗ hổng (CVE): bạn muốn hỏi về một phần mềm, một mã CVE, "
                "hay về các máy của mình?")
    lines = [head, "", "Bạn có thể hỏi, ví dụ:"] + [f"• {s}" for s in suggestions(host)]
    return "\n".join(lines)
