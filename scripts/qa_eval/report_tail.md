## Kiểm tra tách dữ liệu (lượt đo SAU, 24/12/2026)

Mục tiêu: dữ liệu nội bộ của sự cố (IP, tiến trình, tài khoản, nội dung sự cố) không rời máy; chỉ trợ lý CVE
(Agent A) gọi mô hình đám mây và chỉ với dữ liệu CVE công khai.

| Kiểm tra | Cách kiểm | Kết quả |
|---|---|---|
| Hỏi–đáp sự cố trên web (30 lượt) | Bản ghi lượt chạy trong `ai_analysis_runs` + sự kiện trong `ai_decision_trace_events` | 30/30 trả lời ở Tầng 1 (mã tính từ bằng chứng), 0 sự kiện gọi mô hình, không có nhà cung cấp nào được ghi |
| Lời gọi ra đám mây trong lúc hỏi sự cố | Log của manager (lời gọi tới mô hình đám mây được thư viện HTTP ghi từng dòng) trong khoảng 15:19:31–15:20:49 UTC | 0 lời gọi tới dịch vụ mô hình đám mây |
| Telegram: nút Phân tích + câu hỏi về sự cố (18 lượt) | Bản ghi lượt chạy với người yêu cầu `telegram:admin` | 18/18 ở Tầng 1, 0 sự kiện gọi mô hình; tên mô hình ghi nhận là mô hình cục bộ |
| Trợ lý CVE trên web (19 câu) | Log của manager trong khoảng 15:18:45–15:19:31 UTC | 3 lời gọi đám mây, đúng cho 3 câu tra CVE công khai (hai câu về CVE-2010-2075, một câu về UnrealIRCd); 16 câu còn lại do mã trả lời, không gọi mô hình |
| Telegram: 3 câu tra CVE công khai | Mã nguồn + kiểm thử đơn vị (`test_telegram_bot.py`: câu hỏi gửi cho Agent A đã được che thông tin nội bộ) | Chuyển sang Agent A. Lượt đo chạy bot trong một tiến trình riêng nên log của manager không ghi 3 lời gọi này; phần này dựa trên kiểm thử đơn vị, chưa có log thật |

So với lượt TRƯỚC: 18/30 câu hỏi–đáp sự cố trên web được trả lời bằng mô hình đám mây (cột nhà cung cấp trong
`docs/bao-cao/qa-improvement-data/before/incident.json`), và hỏi tự do trên Telegram gửi câu hỏi kèm bản tóm lược sự cố
tới mô hình đám mây (mã nguồn tại tag `truoc-qa-p4`).

## Chưa đạt sau đợt sửa

Không còn câu nào trả đáp án bịa hoặc lạc sang dữ liệu không liên quan, nhưng 9 câu mới đúng một phần:

- "máy có dính virus không", "mạng có bị gì lạ không" (cả ba bề mặt): trả tình hình thật nhưng không nói thẳng vào
  chữ "virus"/"mạng".
- "Hệ thống tôi có an toàn không?" khi hỏi trong một sự cố (web) hoặc trên Telegram: trả mức của sự cố đó, chưa nói
  ở mức toàn hệ thống như trợ lý CVE trên web.
- "Lỗ này đã bị khai thác thật chưa?" trên Telegram: chỉ sang trang web thay vì hỏi lại "lỗ nào?".
- "Phát hiện kiểu tấn công vừa rồi." trong hỏi–đáp sự cố: vẫn trả một dòng "Reverse shell".

Giới hạn của phép đo:

- Bước bấm **Xác nhận chặn** trên Telegram không được bấm trong lượt đo (sẽ chặn IP thật, và máy nạn nhân đang mất
  kết nối); hành vi "xác nhận là chặn ngay, có ghi dấu vết" được kiểm bằng kiểm thử đơn vị.
- Cả 30 câu hỏi sự cố đều rơi vào Tầng 1 nên lượt đo này không đo được chất lượng câu trả lời của mô hình cục bộ
  (Tầng 3) — câu ngoài cây ý định vẫn có thể phải chờ 1–2 phút trên CPU.
- Cột "Đúng ý" là đánh giá của một người rà soát, chưa có người thứ hai chấm độc lập.
