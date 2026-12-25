# Cải thiện hệ thống hỏi–đáp (web + Telegram) — trước và sau

Tài liệu này so sánh **nguyên văn** câu trả lời của hệ thống trước và sau đợt sửa tháng 12/2026, trên cùng một bộ
câu hỏi lấy từ `docs/bao-cao/ux-review.md`.

**Cách đo**

- Bộ câu hỏi: `scripts/qa_eval/questions.json` (19 câu cho trợ lý CVE; 30 lượt hỏi trên 3 sự cố thật; 25 tin nhắn tự do
  và 5 lượt bấm nút trên Telegram).
- Chạy bằng `scripts/qa_eval/run_eval.py before|after` trên hệ thống đang chạy thật, dữ liệu thật trong `larpdb`
  (chỉ đọc; các lượt hỏi–đáp sự cố có ghi bản ghi lượt chạy như khi quản trị viên hỏi trên web).
- Web: gọi đúng API mà giao diện gọi (`/cve-agent/chat` dạng SSE, `/ai/incidents/{id}/questions`).
- Telegram: chạy đúng hàm xử lý của bot (`handle_message`, `handle_callback`) bằng một bot ghi lại bên trong
  container — **không gửi gì tới Telegram thật và không bấm "Xác nhận"** (bước đó chặn IP thật).
- Dữ liệu thô từng câu (thời gian, tầng trả lời, mô hình, trích dẫn) nằm ở `docs/bao-cao/qa-improvement-data/`.

**Cách đọc**

- Cột TRƯỚC / SAU: nguyên văn hệ thống trả về; dòng nghiêng trong ngoặc là thời gian và nơi tạo câu trả lời.
- Cột "Đúng ý": ✅ trả lời đúng điều được hỏi bằng dữ liệu thật (hoặc nói rõ không trả lời được kèm gợi ý);
  ➖ đúng một phần; ❌ lạc ý, cụt, hoặc sai. Đây là đánh giá của người rà soát, ghi ở `scripts/qa_eval/verdicts.json`.
- Sự cố mẫu: REV = `inc_08d17a4782a9` (reverse shell qua UnrealIRCd), WEB = `inc_a4bad2248c44` (xâm nhập web +
  reverse shell), SPIKE = `inc_b34491167b06` (điểm rủi ro tăng vọt).
