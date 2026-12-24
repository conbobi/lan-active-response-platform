# Bot Telegram của LARP EDR

Bot dành cho quản trị viên ở xa, chỉ có điện thoại. Bot nhận tin theo kiểu long-polling, chỉ trả lời đúng một
chat quản trị (`TELEGRAM_ADMIN_CHAT_ID`); tin và nút bấm từ chat khác bị bỏ qua. Mã: `manager/app/services/telegram/`.

## Chặn IP: bấm "Xác nhận" là chặn ngay

1. Trên cảnh báo, bấm **🚫 Chặn IP**. Bot chỉ hỏi lại, kèm địa chỉ sẽ chặn và căn cứ; **chưa tạo gì**.
2. Bấm **✅ Xác nhận**. Đây chính là bước duyệt của quản trị viên: bot gọi `request_block()` rồi
   `approve_block()` (hai hàm có sẵn của `access_control`), lệnh chặn được gửi tới máy trạm ngay. Không có bước
   duyệt nào khác trên web.
3. Bot báo "Đã gửi lệnh chặn", rồi nhắn tiếp kết quả thật khi máy trạm trả lời: "Đã chặn xong" (máy xác nhận luật
   tường lửa), "Chặn chưa thành công" (kèm lý do máy báo), hoặc "Chưa nhận được xác nhận" sau 45 giây.
4. Bấm **Hủy** thì không có gì được tạo. Máy trạm đang offline thì bot báo "Chưa chặn được" và cũng không để lại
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
