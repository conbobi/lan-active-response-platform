#!/usr/bin/env python3
"""Dựng docs/bao-cao/qa-improvement.md từ dữ liệu đo thật (docs/bao-cao/qa-improvement-data/{before,after}) + nhận xét từng câu.

    python3 scripts/qa_eval/build_report.py

Cột TRƯỚC/SAU là NGUYÊN VĂN câu trả lời hệ thống trả về (chỉ đổi xuống dòng thành <br> cho vừa ô bảng).
Nhận xét "đúng ý / chưa" là đánh giá của người rà soát, lưu ở scripts/qa_eval/verdicts.json."""
import html, json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
DATA = os.path.join(ROOT, "docs", "bao-cao", "qa-improvement-data")
OUT = os.path.join(ROOT, "docs", "bao-cao", "qa-improvement.md")


def load(phase, name):
    path = os.path.join(DATA, phase, name + ".json")
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else None


def cell(text, limit=None):
    text = (text or "").strip()
    if limit and len(text) > limit:
        text = text[:limit].rstrip() + f" … (cắt bớt, còn {len(text) - limit} ký tự — bản đầy đủ trong tệp JSON)"
    text = text.replace("|", "\\|").replace("\r", "")
    return re.sub(r"\n+", "<br>", text) or "—"


def cve_answer(row):
    if row is None:
        return "", ""
    cites = len((row.get("citations") or {}).get("citations") or [])
    src = (row.get("meta") or {}).get("source")
    how = {"internal": "mã tính từ dữ liệu nội bộ, không gọi mô hình", "clarify": "hỏi lại, không gọi mô hình"}.get(
        src, "mô hình đám mây (dữ liệu CVE công khai)" if row.get("token_events", 0) > 1 else "mã, không gọi mô hình")
    extra = ""
    if row.get("suggestions"):
        extra = "<br>*Gợi ý bấm được:* " + " · ".join(row["suggestions"])
    meta = f"{row.get('total_s')} s · {cites} trích dẫn · {how}"
    return cell(row.get("text")) + extra, meta


def inc_answer(row):
    if row is None:
        return "", ""
    recs = "".join(f"<br>→ {r.get('text')}" for r in (row.get("recommendations") or []))
    tier = row.get("tier")
    provider = ",".join(row.get("providers") or []) or "không gọi mô hình"
    where = "đám mây" if "gemini" in provider else "cục bộ" if provider != "không gọi mô hình" else "mã (Tầng 1)"
    meta = f"{row.get('total_s')} s · tầng {tier} · {where}"
    return cell(row.get("conclusion")) + cell(recs).replace("—", "") , meta


def tg_answer(row):
    if row is None:
        return "", ""
    parts = []
    for o in row.get("out") or []:
        if o.get("type") == "message":
            text = html.unescape(re.sub(r"<[^>]+>", "", o.get("text") or ""))
            buttons = [b for row in (o.get("buttons") or []) for b in (row if isinstance(row, list) else [row])]
            parts.append(text + (f"\n[nút: {' | '.join(map(str, buttons))}]" if buttons else ""))
        elif o.get("type") == "toast":
            parts.append(f"(thông báo nổi: {o.get('text')})")
    return cell("\n\n".join(parts), 1800), f"{row.get('elapsed_s')} s"


def verdict(v, key):
    item = (v or {}).get(key) or {}
    mark = lambda x: {True: "✅", False: "❌", None: "—"}.get(x, "➖" if x == "partial" else "—")
    return mark(item.get("before")), mark(item.get("after")), item.get("note", "")


def table(title, rows_b, rows_a, answer, key_of, label_of, verdicts):
    lines = [f"### {title}", "", "| # | Câu hỏi | TRƯỚC | SAU | Đúng ý (trước → sau) | Cải thiện |", "|---|---|---|---|---|---|"]
    after = {key_of(r): r for r in (rows_a or [])}
    ok_b = ok_a = 0
    for i, row in enumerate(rows_b or [], 1):
        key = key_of(row)
        tb, mb = answer(row)
        ta, ma = answer(after.get(key))
        vb, va, note = verdict(verdicts, key)
        ok_b += vb == "✅"
        ok_a += va == "✅"
        lines.append(f"| {i} | {cell(label_of(row))} | {tb}<br>*({mb})* | {(ta + '<br>*(' + ma + ')*') if ta else '*(chưa đo)*'} "
                     f"| {vb} → {va} | {cell(note)} |")
    n = len(rows_b or [])
    lines += ["", f"**Trả lời đúng ý: {ok_b}/{n} trước → {ok_a}/{n} sau.**" if rows_a else f"**Trả lời đúng ý trước khi sửa: {ok_b}/{n}.**", ""]
    return lines, (ok_b, ok_a, n)


def main():
    v = json.load(open(os.path.join(HERE, "verdicts.json"), encoding="utf-8")) if os.path.exists(os.path.join(HERE, "verdicts.json")) else {}
    head = open(os.path.join(HERE, "report_head.md"), encoding="utf-8").read() if os.path.exists(os.path.join(HERE, "report_head.md")) else "# Cải thiện hỏi–đáp\n"
    out, totals = [head.rstrip(), ""], {}
    specs = [
        ("cve", "1. Trợ lý CVE trên web (19 câu)", cve_answer, lambda r: r["question"], lambda r: r["question"]),
        ("incident", "2. Hỏi–đáp sự cố trên web (30 câu, 3 sự cố)", inc_answer,
         lambda r: f"{r['incident_key']}|{r['question']}", lambda r: f"[{r['incident_key']}] {r['question']}"),
        ("telegram", "3. Telegram (25 tin nhắn tự do + 5 nút bấm)", tg_answer, lambda r: r["input"], lambda r: r["input"]),
    ]
    for name, title, answer, key_of, label_of in specs:
        lines, totals[name] = table(title, load("before", name), load("after", name), answer, key_of, label_of, v.get(name))
        out += lines
    summary = ["## Tổng hợp", "", "| Bề mặt | Đúng ý trước | Đúng ý sau | Số câu |", "|---|---|---|---|"]
    for name, label in (("cve", "Web — trợ lý CVE"), ("incident", "Web — hỏi–đáp sự cố"), ("telegram", "Telegram")):
        b, a, n = totals[name]
        summary.append(f"| {label} | {b} | {a if load('after', name) else 'chưa đo'} | {n} |")
    tail_path = os.path.join(HERE, "report_tail.md")
    tail = [open(tail_path, encoding="utf-8").read().rstrip()] if os.path.exists(tail_path) else []
    text = "\n".join(out[:2] + summary + [""] + out[2:] + tail) + "\n"
    open(OUT, "w", encoding="utf-8").write(text)
    print(OUT, len(text), totals)


if __name__ == "__main__":
    main()
