"""Diễn đạt dễ hiểu cho quản trị viên không chuyên — dùng chung cho trợ lý CVE, hỏi–đáp sự cố và Telegram.

Chỉ là bảng ánh xạ cố định từ dữ liệu có sẵn (tiêu đề sự cố, mức độ, thời gian) sang tiếng Việt có dấu.
Không gọi mô hình, không suy đoán: tiêu đề không nhận ra thì trả lại nguyên văn.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

VN_TZ = timezone(timedelta(hours=7))

SEVERITY_VI = {"critical": "Nghiêm trọng", "high": "Cao", "medium": "Trung bình", "low": "Thấp", "info": "Thông tin"}

# (mẫu trên tiêu đề viết thường, tên loại sự cố bằng tiếng Việt, một câu giải thích cho người không chuyên)
_KINDS = (
    (r"web application compromise.*reverse shell|reverse shell.*web",
     "Máy chủ web bị xâm nhập và bị mở kênh điều khiển từ xa",
     "Kẻ tấn công đã lợi dụng trang web để chạy lệnh trên máy, rồi cho máy tự kết nối ngược về máy của chúng "
     "(reverse shell) để điều khiển từ xa."),
    (r"web application compromise",
     "Máy chủ web bị xâm nhập",
     "Có dấu hiệu kẻ tấn công lợi dụng trang web (tải tệp lạ lên hoặc chèn lệnh) để chạy lệnh trên máy."),
    (r"reverse shell",
     "Máy bị mở kênh điều khiển từ xa (reverse shell)",
     "Một tiến trình trên máy đã tự kết nối ra ngoài và trao quyền gõ lệnh cho bên kia — dấu hiệu máy đang bị "
     "điều khiển từ xa."),
    (r"webshell",
     "Phát hiện tệp điều khiển từ xa cài trên máy chủ web (webshell)",
     "Trên máy chủ web có tệp cho phép người ngoài chạy lệnh qua trình duyệt."),
    (r"brute force .*thành công|brute force .*thanh cong",
     "Dò mật khẩu thành công — nghi máy đã bị chiếm",
     "Có người thử rất nhiều mật khẩu và đã đăng nhập được vào máy."),
    (r"authentication brute force|brute force|dò mật khẩu",
     "Bị dò mật khẩu đăng nhập",
     "Có người đang thử liên tục nhiều mật khẩu để đăng nhập vào máy."),
    (r"syn flood|ddos",
     "Bị tấn công làm nghẽn mạng (SYN flood)",
     "Máy nhận một lượng rất lớn yêu cầu kết nối giả nhằm làm dịch vụ chậm hoặc ngừng."),
    (r"sqli|sql injection",
     "Trang web bị dò lỗi chèn lệnh cơ sở dữ liệu (SQL injection)",
     "Có người gửi các yêu cầu đặc biệt tới trang web để tìm cách đọc hoặc sửa cơ sở dữ liệu."),
    (r"web service scan|network service scanning|port scan|scanning",
     "Bị dò quét dịch vụ mạng",
     "Có máy khác đang thăm dò xem máy này mở những cổng và dịch vụ nào — thường là bước chuẩn bị tấn công."),
    (r"automated http activity",
     "Có công cụ tự động gửi nhiều yêu cầu tới trang web",
     "Một công cụ (không phải người dùng thật) đang gửi yêu cầu web liên tục tới máy."),
    (r"high risk threat spike|threat spike",
     "Điểm rủi ro của máy tăng đột biến",
     "Nhiều dấu hiệu bất thường nhỏ xuất hiện cùng lúc trên máy; chưa xác định được một kiểu tấn công cụ thể."),
)


def incident_kind(title: Optional[str]) -> Optional[str]:
    """Tên loại sự cố bằng tiếng Việt, suy từ tiêu đề do hệ thống phát hiện đặt. None nếu không nhận ra."""
    low = (title or "").lower()
    for pattern, name, _ in _KINDS:
        if re.search(pattern, low):
            return name
    return None


# Vì sao loại sự cố này đáng lo — hệ quả chung của LOẠI tấn công (không phải dữ kiện của một sự cố cụ thể).
_IMPACT = (
    (r"web application compromise.*reverse shell|reverse shell.*web",
     "kẻ tấn công đã chạy được lệnh trên máy chủ web và có thể điều khiển máy từ xa"),
    (r"web application compromise", "kẻ tấn công có dấu hiệu chạy được lệnh trên máy chủ web"),
    (r"reverse shell", "bên ngoài có thể gõ lệnh tuỳ ý trên máy này từ xa"),
    (r"webshell", "người ngoài có thể chạy lệnh trên máy chủ web qua trình duyệt"),
    (r"brute force .*thành công|brute force .*thanh cong", "kẻ tấn công đã có một tài khoản đăng nhập được vào máy"),
    (r"authentication brute force|brute force|dò mật khẩu",
     "đang bị dò mật khẩu; nếu mật khẩu yếu thì có thể bị đăng nhập trái phép"),
    (r"syn flood|ddos", "dịch vụ có thể chậm hoặc ngừng, người dùng thật không truy cập được"),
    (r"sqli|sql injection", "nếu trang web có lỗi, dữ liệu trong cơ sở dữ liệu có thể bị đọc hoặc sửa"),
    (r"web service scan|network service scanning|port scan|scanning",
     "đây mới là bước thăm dò, chưa có dấu hiệu đã vào được máy"),
    (r"automated http activity", "mới là công cụ tự động gửi yêu cầu, chưa có dấu hiệu xâm nhập"),
    (r"high risk threat spike|threat spike",
     "nhiều dấu hiệu bất thường xuất hiện cùng lúc nhưng chưa rõ là kiểu tấn công nào"),
)


def incident_impact(title: Optional[str]) -> Optional[str]:
    low = (title or "").lower()
    for pattern, impact in _IMPACT:
        if re.search(pattern, low):
            return impact
    return None


_LOOKALIKE = re.compile("[\u0250-\u02af\u1d00-\u1d7f\u0370-\u03ff\u0400-\u04ff]")


def vietnamese_text_problem(text: Optional[str]) -> Optional[str]:
    """Lý do một câu trả lời tiếng Việt không dùng được: rớt hết dấu, hoặc có ký tự "giả chữ" (chữ Kirin, chữ hoa
    nhỏ, ký hiệu ngữ âm) trộn vào. None nếu ổn."""
    if _LOOKALIKE.search(text or ""):
        return "Câu trả lời có ký tự lạ trộn trong chữ (không phải chữ cái tiếng Việt)."
    if len((text or "").split()) >= 4 and not has_vietnamese_diacritics(text):
        return "Câu trả lời viết tiếng Việt không dấu."
    return None


def incident_explanation(title: Optional[str]) -> Optional[str]:
    low = (title or "").lower()
    for pattern, _, explanation in _KINDS:
        if re.search(pattern, low):
            return explanation
    return None


def plain_title(title: Optional[str]) -> str:
    """Tên dễ hiểu của sự cố; tiêu đề lạ thì giữ nguyên (bỏ đuôi '(Score: …)' và nhãn '[HIGH]')."""
    kind = incident_kind(title)
    if kind:
        return kind
    cleaned = re.sub(r"\s*\(Score:[^)]*\)", "", title or "").strip()
    cleaned = re.sub(r"^\[[A-Z]+\]\s*", "", cleaned)
    return cleaned or "Sự cố chưa có tên"


def severity_vi(value) -> str:
    key = str(getattr(value, "value", value) or "").lower()
    return SEVERITY_VI.get(key, key or "chưa rõ")


def vn_time(value: Optional[datetime], *, with_date: bool = True) -> str:
    """Giờ Việt Nam (UTC+7), ví dụ '16:52 ngày 24/12'. Chuỗi rỗng nếu không có thời điểm."""
    if value is None:
        return ""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    local = value.astimezone(VN_TZ)
    return local.strftime("%H:%M ngày %d/%m") if with_date else local.strftime("%H:%M")


def has_vietnamese_diacritics(text: Optional[str]) -> bool:
    """True nếu văn bản có ít nhất một chữ tiếng Việt có dấu (kể cả đ). Dùng để phát hiện câu trả lời bị rớt dấu."""
    return bool(re.search(r"[àáảãạăằắẳẵặâầấẩẫậèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵđ]",
                          (text or "").lower()))
