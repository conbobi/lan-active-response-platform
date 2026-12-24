"""Telegram HTML formatter and rich SOC card builders.

Telegram's HTML parse_mode supports only a strict subset of tags:
  <b>, <i>, <u>, <s>, <code>, <pre>, <a href="...">, <blockquote>.
Raw Markdown returned by LLMs (**, *, `, ```, ###, - bullets) renders as ugly raw symbols when passed
through plain html-escape. This module converts common Markdown cleanly into safe Telegram HTML,
prevents attacker-controlled HTML injection, and splits long replies without breaking open tags.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

TELEGRAM_MAX_LEN = 3950  # Telegram hard limit is 4096 chars; keep safe margin for closing tags

_DIVIDER = "━━━━━━━━━━━━━━━━━━━━"

_SEV_META = {
    "critical": ("🔴", "NGHIÊM TRỌNG"),
    "high": ("🟠", "CAO"),
    "medium": ("🟡", "TRUNG BÌNH"),
    "low": ("🟢", "THẤP"),
}


def esc(value: Any) -> str:
    """HTML-escape untrusted text so attacker strings never inject Telegram HTML tags."""
    return (
        str(value if value is not None else "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def severity_badge(raw: Any) -> str:
    val = getattr(raw, "value", None) or getattr(raw, "name", None) or raw
    key = str(val or "").strip().lower()
    icon, label = _SEV_META.get(key, ("⚪", esc(val or "KHÔNG RÕ").upper()))
    return f"{icon} <b>{label}</b>"


def md_to_telegram_html(text: str) -> str:
    """Convert LLM Markdown (headings, bold, italic, inline/fenced code, bullets) into safe Telegram HTML."""
    raw = (text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not raw:
        return ""

    # 1. Extract fenced code blocks first so inner characters stay untouched.
    code_blocks: List[str] = []

    def _stash_block(match: re.Match) -> str:
        body = match.group(2).strip("\n")
        idx = len(code_blocks)
        code_blocks.append(f"<pre><code>{esc(body)}</code></pre>")
        return f"\x00CODEBLOCK{idx}\x00"

    text_step = re.sub(r"```([a-zA-Z0-9_+-]*)\n?(.*?)```", _stash_block, raw, flags=re.DOTALL)

    # 2. Extract inline code spans `...`
    inline_codes: List[str] = []

    def _stash_inline(match: re.Match) -> str:
        idx = len(inline_codes)
        inline_codes.append(f"<code>{esc(match.group(1))}</code>")
        return f"\x00INLINECODE{idx}\x00"

    text_step = re.sub(r"`([^`\n]+)`", _stash_inline, text_step)

    # 3. Escape all remaining HTML special characters so no raw tags slip through.
    text_step = esc(text_step)

    # 4. Line-by-line structural formatting (headings, bullets, horizontal rules).
    out_lines: List[str] = []
    for line in text_step.split("\n"):
        stripped = line.strip()
        # Horizontal rule
        if re.fullmatch(r"[-_*]{3,}", stripped):
            out_lines.append(_DIVIDER)
            continue
        # Markdown headings: ### Title -> 📌 <b>Title</b>
        m_head = re.match(r"^#{1,6}\s+(.+)$", stripped)
        if m_head:
            heading = m_head.group(1).strip().strip("*")
            out_lines.append(f"\n📌 <b>{heading}</b>")
            continue
        # Bullet list items: - text or * text (keep nested indent lightly)
        m_bullet = re.match(r"^(\s*)[-*•]\s+(.+)$", line)
        if m_bullet:
            indent = "  " if len(m_bullet.group(1)) >= 2 else ""
            out_lines.append(f"{indent}• {m_bullet.group(2).strip()}")
            continue
        out_lines.append(line)

    formatted = "\n".join(out_lines)

    # 5. Inline bold (**text** or __text__) and italic (*text*)
    formatted = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", formatted)
    formatted = re.sub(r"__(.+?)__", r"<b>\1</b>", formatted)
    # Italic: match *word...* only when not preceded/followed by spaces or another *
    formatted = re.sub(r"(?<!\*)\*(?!\s)([^*\n]+?)(?<!\s)\*(?!\*)", r"<i>\1</i>", formatted)

    # 6. Restore inline code & fenced blocks
    for idx, snippet in enumerate(inline_codes):
        formatted = formatted.replace(f"\x00INLINECODE{idx}\x00", snippet)
    for idx, block in enumerate(code_blocks):
        formatted = formatted.replace(f"\x00CODEBLOCK{idx}\x00", block)

    # 7. Clean up excessive empty lines
    formatted = re.sub(r"\n{3,}", "\n\n", formatted).strip()
    return formatted


def strip_html_tags(text: str) -> str:
    """Fallback plain-text renderer if Telegram rejects HTML entities."""
    plain = re.sub(r"</?(?:b|i|u|s|code|pre|blockquote|a)(?:\s+[^>]*)?>", "", text or "")
    return (
        plain.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
    )


def split_telegram_html(text: str, limit: int = TELEGRAM_MAX_LEN) -> List[str]:
    """Split a Telegram HTML message cleanly into <= limit chunks without leaving unclosed tags."""
    if len(text) <= limit:
        return [text]

    chunks: List[str] = []
    remaining = text
    while len(remaining) > limit:
        cut = remaining.rfind("\n\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind("\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind(" ", 0, limit)
        if cut <= 0:
            cut = limit
        piece = remaining[:cut].rstrip()
        remaining = remaining[cut:].lstrip()
        # Avoid splitting inside an HTML tag (<...>)
        if piece.rfind("<") > piece.rfind(">"):
            tag_start = piece.rfind("<")
            remaining = piece[tag_start:] + "\n" + remaining
            piece = piece[:tag_start].rstrip()
        chunks.append(piece)
    if remaining:
        chunks.append(remaining)

    # Balance simple tags across chunks if needed
    balanced: List[str] = []
    for chunk in chunks:
        for tag in ("pre", "code", "blockquote", "b", "i"):
            opens = len(re.findall(rf"<{tag}\b[^>]*>", chunk))
            closes = len(re.findall(rf"</{tag}>", chunk))
            if opens > closes:
                chunk += f"</{tag}>" * (opens - closes)
            elif closes > opens:
                chunk = (f"<{tag}>" * (closes - opens)) + chunk
        balanced.append(chunk)
    return balanced


# ── Structured SOC Message Cards ──────────────────────────────────────────────────────────────────

def format_alert_card(
    *,
    incident_id: str,
    title: str,
    severity: Any,
    agent_id: Optional[str],
    risk_score: float,
    source_ip: Optional[str] = None,
    created_at_str: str = "",
    plain: Optional[str] = None,
) -> str:
    lines = [
        f"🚨 <b>Sự cố mới</b> · {severity_badge(severity)}",
        _DIVIDER,
        f"📌 <b>{esc(title)}</b>",
        *([f"🧭 <i>{esc(plain)}</i>"] if plain else []),      # một dòng dễ hiểu: đang bị tấn công kiểu gì
        "",
        f"🖥️ <b>Máy trạm:</b> <code>{esc(agent_id or 'không rõ')}</code>",
        f"📊 <b>Điểm rủi ro:</b> <b>{risk_score:.0f}/100</b>",
    ]
    if source_ip:
        lines.append(f"🌐 <b>IP nguồn:</b> <code>{esc(source_ip)}</code>")
    meta_parts = [f"Mã: <code>{esc(incident_id)}</code>"]
    if created_at_str:
        meta_parts.append(f"🕒 {esc(created_at_str)}")
    lines.append("🆔 " + " · ".join(meta_parts))
    lines.append("")
    lines.append("<i>💡 Bấm nút bên dưới để phân tích AI, hỏi đáp nhanh hoặc gửi lệnh tới Agent.</i>")
    return "\n".join(lines)


def format_analysis_card(
    *,
    incident_id: str,
    incident_title: Optional[str],
    summary: Optional[str],
    root_cause: Optional[str],
    mitre_labels: Sequence[str],
    confidence: Optional[float],
    model_name: Optional[str],
) -> str:
    parts = [
        f"🔍 <b>Phân tích AI</b> · <code>{esc(incident_id)}</code>",
        _DIVIDER,
    ]
    if incident_title:
        parts.append(f"📌 <b>{esc(incident_title)}</b>")
    if summary:
        parts.append("\n🧠 <b>Tóm tắt nhận định</b>\n" + md_to_telegram_html(summary.strip()[:1400]))
    if root_cause:
        parts.append("\n🎯 <b>Nguyên nhân gốc</b>\n" + md_to_telegram_html(root_cause.strip()[:600]))
    if mitre_labels:
        chips = "  ".join(f"<code>{esc(lbl)}</code>" for lbl in mitre_labels[:5])
        parts.append(f"\n🏷️ <b>MITRE ATT&amp;CK:</b> {chips}")
    conf_str = f"{confidence:.0%}" if isinstance(confidence, (int, float)) else "n/a"
    parts.append(f"\n<i>⚙️ Độ tin cậy: {conf_str} · Model: {esc(model_name or 'n/a')}</i>")
    return "\n".join(parts)


def format_incident_brief(*, incident_id: str, incident_title: Optional[str], body: str) -> str:
    """Thẻ "Phân tích" của Agent C: phần thân đã chia mục (chuyện gì đang xảy ra / nguy hiểm cỡ nào / nên làm gì)."""
    parts = [f"🔍 <b>Phân tích sự cố</b> · <code>{esc(incident_id)}</code>", _DIVIDER]
    if incident_title:
        parts.append(f"📌 <b>{esc(incident_title[:140])}</b>")
    sections = []
    for block in (body or "").split("\n\n"):
        head, _, rest = block.partition("\n")
        if head.startswith(("🧭", "⚠️", "🚪", "🛠")) and "<b>" in head:      # tiêu đề mục do bot tự đặt
            sections.append(head + ("\n" + md_to_telegram_html(rest) if rest else ""))
        else:
            sections.append(md_to_telegram_html(block))
    parts.append("\n\n".join(sections))
    parts.append("<i>Trợ lý chạy tại chỗ — dữ liệu sự cố không rời máy.</i>")
    return "\n\n".join(parts)


def format_qa_card(
    *,
    question: str,
    answer: str,
    incident_id: Optional[str] = None,
    incident_title: Optional[str] = None,
    source: Optional[str] = None,
) -> str:
    header = "🤖 <b>Trợ lý SOC AI</b>"
    if incident_id:
        header += f" · <code>{esc(incident_id)}</code>"
    parts = [header, _DIVIDER]
    if incident_title:
        parts.append(f"📌 <i>{esc(incident_title[:120])}</i>")
    q_clean = esc((question or "").strip()[:220])
    if q_clean:
        parts.append(f"<blockquote>❓ {q_clean}</blockquote>")
    parts.append(md_to_telegram_html(answer))
    if source:
        parts.append(f"<i>{esc(source)}</i>")
    return "\n\n".join(parts)


_HELP_ASK_LEGACY = (
    "<b>💬 Hỏi đáp AI trực tiếp:</b>",
    "Chỉ cần <b>nhắn câu hỏi tiếng Việt bất kỳ</b> (ví dụ: <i>\"Sự cố này là gì, hacker đã chạy lệnh gì?\"</i>) — bot sẽ đối chiếu bằng chứng thật của sự cố gần nhất và trả lời ngay.",
)
_HELP_ASK_AGENT_C = (
    "<b>💬 Hỏi trợ lý bằng tiếng Việt:</b>",
    "Nhắn câu hỏi bất kỳ, ví dụ: <i>«hệ thống bị cái gì vậy?»</i>, <i>«sự cố này nghiêm trọng không?»</i>, "
    "<i>«tôi nên làm gì?»</i>. Câu về sự cố được trợ lý chạy tại chỗ trả lời từ bằng chứng của sự cố mới nhất "
    "(dữ liệu sự cố không rời máy). Câu tra lỗ hổng như <i>«CVE-2010-2075 là gì?»</i> hay <i>«lỗ hổng nào cần vá "
    "gấp?»</i> được chuyển sang trợ lý tra cứu lỗ hổng.",
    "",
    "<b>🚫 Chặn IP:</b> bấm Chặn IP trên cảnh báo rồi bấm Xác nhận là chặn ngay; bot nhắn lại khi máy trạm xác nhận.",
)


def format_help_card(agent_c: bool = False) -> str:
    return "\n".join([
        "🛡️ <b>LARP SOC Bot — Trung tâm điều hành Telegram</b>",
        _DIVIDER,
        "Bạn có thể bấm nhanh các nút menu bên dưới hoặc gõ trực tiếp:",
        "",
        "<b>📋 Lệnh nhanh:</b>",
        "• /status — Tổng quan hệ thống (Agent, sự cố, IP đang chặn)",
        "• /incidents — Danh sách sự cố mới nhất đang mở",
        "• /agents — Trạng thái máy trạm &amp; tài nguyên CPU/RAM",
        "• /blocks — Các địa chỉ IP đang bị chặn (có nút gỡ nhanh)",
        "• /menu — Mở bảng điều khiển nhanh",
        "",
        *(_HELP_ASK_AGENT_C if agent_c else _HELP_ASK_LEGACY),
    ])


def format_status_card(
    *,
    online_agents: int,
    total_agents: int,
    open_incidents: int,
    critical_incidents: int,
    active_blocks: int,
    latest_incident_id: Optional[str] = None,
    latest_incident_title: Optional[str] = None,
) -> str:
    lines = [
        "📊 <b>Tổng quan trạng thái LARP SOC</b>",
        _DIVIDER,
        f"🖥️ <b>Máy trạm Online:</b> <b>{online_agents}/{total_agents}</b>",
        f"🚨 <b>Sự cố đang mở:</b> <b>{open_incidents}</b> (🔴 Nghiêm trọng: <b>{critical_incidents}</b>)",
        f"🚫 <b>IP đang bị chặn:</b> <b>{active_blocks}</b>",
    ]
    if latest_incident_id:
        lines.append("")
        lines.append(f"📌 <b>Sự cố mới nhất:</b> <code>{esc(latest_incident_id)}</code>")
        if latest_incident_title:
            lines.append(f"<i>{esc(latest_incident_title[:120])}</i>")
    return "\n".join(lines)

