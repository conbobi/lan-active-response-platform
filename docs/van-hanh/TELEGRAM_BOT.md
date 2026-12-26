# Bot Telegram của LARP EDR

Bot dành cho quản trị viên ở xa, chỉ có điện thoại. Bot nhận tin theo kiểu long-polling, chỉ trả lời đúng một
chat quản trị (`TELEGRAM_ADMIN_CHAT_ID`); tin và nút bấm từ chat khác bị bỏ qua. Mã: `manager/app/services/telegram/`.

## Chặn IP: bấm "Xác nhận" là chặn ngay

1. Trên cảnh báo, bấm **🚫 Chặn IP**. Bot chỉ hỏi lại, kèm địa chỉ sẽ chặn và căn cứ; **chưa tạo gì**.
2. Bấm **✅ Xác nhận**. Đây chính là bước duyệt của quản trị viên: bot gọi `request_block()` rồi
   `approve_block()` (hai hàm có sẵn của `access_control`), lệnh chặn được gửi tới máy trạm ngay. Không có bước
   duyệt nào khác trên web.
3. Bot báo "Đã gửi lệnh chặn", rồi nhắn tiếp kết quả thật khi máy trạm trả lời: "Đã chặn xong" (máy vừa đọc lại
   tường lửa và thấy luật ở cả hai chiều), "CHƯA chặn được" (kèm lý do máy báo), hoặc "Chưa nhận được xác nhận" sau
   45 giây. "Đã chặn xong" chỉ được gửi khi trạng thái tường lửa là đang chặn.
4. Địa chỉ **đã có lệnh chặn từ trước**: bot không trả lời từ bản ghi. Nó yêu cầu máy trạm đọc lại tường lửa (luật mất
   vì máy khởi động lại thì áp lại) rồi mới nhắn kết quả. Chi tiết và sự cố 26/12/2026: [CHAN_IP.md](CHAN_IP.md).
5. Cảnh báo **không ghi địa chỉ nguồn** (ví dụ "Webshell Detection on Linux", "High Risk Threat Spike"): mặc định bot
   chỉ báo "Sự cố này không có IP nguồn hợp lệ để chặn". Với `TELEGRAM_BLOCK_RELATED_ENABLED=true`, bot liệt kê sự cố
   khác trên cùng máy, trong 10 phút quanh đó, có địa chỉ đã xác minh (sự cố cùng chuỗi tiến trình xếp trước), mỗi địa
   chỉ một nút. Nút đó mở bước xác nhận của chính sự cố có địa chỉ; chưa có gì bị chặn cho tới khi bấm Xác nhận. Bot
   không lấy địa chỉ từ dòng lệnh của tiến trình.
6. Bấm **Hủy** thì không có gì được tạo. Máy trạm đang offline thì bot báo "Chưa chặn được" và cũng không để lại
   yêu cầu treo.

Dấu vết: bản ghi chặn có người yêu cầu và người duyệt là `telegram:admin`, nhật ký của lần chặn có thêm dòng
`telegram_confirmed` với nguồn duyệt **Telegram (admin)**. Trang **Chặn IP** và tab "Chặn IP đang hiệu lực" của
**Lịch sử ứng phó** trên web hiện đúng dấu vết này (cột Nguồn: Telegram; Phê duyệt bởi: Telegram (admin)).

## Hàng "Chờ phê duyệt" dành cho ai

| Ai khởi tạo lệnh chặn | Bước duyệt |
|---|---|
| Quản trị viên trên Telegram (Chặn IP → Xác nhận) | Chính nút Xác nhận; chặn ngay |
| Quản trị viên trên web (hộp thoại Chặn IP → Xác nhận chặn) | Chính nút Xác nhận chặn khi bật `RESPONSE_BLOCK_CONFIRM_APPROVES_ENABLED`; tắt cờ thì yêu cầu vào hàng chờ như trước |
| Chính sách phản ứng tự động (chế độ cần duyệt) | Vào hàng **Chờ phê duyệt**, quản trị viên duyệt hoặc từ chối trên web |
| Tài khoản không có quyền duyệt (operator) | Vào hàng **Chờ phê duyệt** |

Lệnh `/blocks` liệt kê IP đang bị chặn, và nói rõ nếu còn lệnh đang chờ máy trạm xác nhận hoặc yêu cầu đang chờ duyệt.

## Phân tích sự cố và hỏi tự do: Agent C chạy tại chỗ

Bật bằng `TELEGRAM_AGENT_C_ENABLED=true`.

- **Nút 🔍 Phân tích** trên cảnh báo chạy Agent C trên đúng sự cố đó và trả một thẻ ba mục: *Chuyện gì đang xảy
  ra*, *Nguy hiểm cỡ nào*, *Nên làm gì* (các bước theo thứ tự, kèm nút Chặn IP / Lệnh Agent ngay bên dưới).
- **Hỏi tự do** ("hệ thống bị cái gì vậy?", "sự cố này nghiêm trọng không?", "tôi nên làm gì?") dùng chính lõi
  hỏi–đáp của web (`risk_analyst.answer_question`): cây ý định trả lời từ bằng chứng trong khoảng một giây; câu nào
  cây không nhận ra mới tới mô hình cục bộ và cổng kiểm chứng. Câu hỏi được hiểu là về sự cố mới nhất bot đã cảnh báo.
- **Bốn nút hỏi nhanh** (Sự cố này là gì / Nguy hiểm cỡ nào / Nên làm gì / Vào bằng đường nào) đều trả lời ngay.
- **Khi phải chờ mô hình** (chạy CPU, có thể vài phút): sau 2,5 giây bot nhắn "⏳ Đang phân tích…", rồi gửi kết quả
  khi xong. Việc chờ chạy nền nên trong lúc đó các nút khác (kể cả Chặn IP) vẫn dùng được.
- Mỗi lượt hỏi được ghi như một lượt hỏi trên web, người hỏi là `telegram:admin`.

### Định tuyến câu hỏi

| Câu hỏi | Ai trả lời | Dữ liệu rời máy? |
|---|---|---|
| Về sự cố (là gì, nguy hiểm, đường vào, nên làm gì, tiến trình, kết nối…) | Agent C, cục bộ | Không |
| Có mã CVE, tên phần mềm + "lỗ hổng", "đang bị khai thác", "CVE mới" | Agent A (tra CVE/KEV) | Chỉ câu hỏi đã che tên máy/IP và dữ liệu CVE công khai |
| Về toàn hệ thống (máy nào nguy cơ cao nhất, lỗ hổng nào cần vá gấp, có sự cố nghiêm trọng nào không) | Agent A, tính bằng mã từ dữ liệu của hệ thống, không gọi mô hình | Không |
| "Tạo luật…" | Bot chỉ sang trang soạn luật trên web; không tự tạo hay bật luật | Không |
| Mơ hồ ("chat room có an toàn không") | Agent C hỏi lại kèm ví dụ câu hỏi | Không |

Phân tách dữ liệu không phụ thuộc cờ trên: câu hỏi về sự cố trên Telegram chỉ gọi mô hình đám mây khi đặt rõ
`AI_ANALYST_FORCE_LOCAL=false` (mặc định là cục bộ, giống web).
