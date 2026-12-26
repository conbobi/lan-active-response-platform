# Chặn IP: khi nào được gọi là "đã chặn"

Tài liệu vận hành cho quản trị viên. Cập nhật 26/12/2026, sau sự cố "báo chặn thành công nhưng không chặn thật".

## Luật chặn nằm ở đâu

Luật nằm trong tường lửa của **máy được bảo vệ**, do Agent trên máy đó thêm và gỡ. Manager chỉ ra lệnh và ghi nhận.

| Máy được bảo vệ | Công cụ | Nơi đặt luật |
|---|---|---|
| Linux mới (có `nft`) | nftables | bảng `inet larp_blocklist`, chuỗi `input` và `output` |
| Linux cũ, ví dụ Ubuntu 14.04 (chỉ có `iptables`) | iptables | chuỗi `LARP_BLOCK_IN` (gọi từ `INPUT`) và `LARP_BLOCK_OUT` (gọi từ `OUTPUT`) |

Mỗi lệnh chặn thêm hai luật `DROP`, một cho gói **từ** địa chỉ đó và một cho gói **tới** địa chỉ đó, cùng mang chú
thích `larp-block:<mã lệnh chặn>`. Gỡ chặn chỉ xóa đúng hai luật có mã đó.

Xem bằng tay trên máy được bảo vệ:

```bash
iptables -S | grep larp-block            # máy chỉ có iptables
iptables -L LARP_BLOCK_OUT -v -n -x      # cột pkts: số gói đã bị chặn
nft list table inet larp_blocklist       # máy có nft
```

**Luật iptables không tồn tại qua khởi động lại.** Máy được bảo vệ khởi động lại là tường lửa trống.

## Khi nào hệ thống nói "đã chặn"

- Agent áp luật, **đọc lại tường lửa**, và chỉ trả biên nhận thành công khi thấy đủ luật ở cả hai chiều. Manager chỉ
  ghi `Đã xác minh / Đã chặn` theo biên nhận đó.
- Agent báo trạng thái tường lửa cho Manager **mỗi 60 giây** (lần đầu 10 giây sau khi nối). Luật không còn thì bản ghi
  chuyển thành "Chưa chặn" và nhật ký ghi "Firewall không còn rule chặn".
- Bấm chặn một địa chỉ **đã có bản ghi đang chặn** (trên web hay Telegram): Manager không trả lời từ bản ghi. Nó gửi lại
  đúng lệnh cũ; Agent đọc tường lửa thật, luật còn thì xác nhận, luật mất thì áp lại. Kết quả chỉ báo sau biên nhận mới.
- Không áp được (máy không có công cụ tường lửa, lệnh tường lửa lỗi): bản ghi là **Thất bại**, Telegram báo
  "❌ CHƯA chặn được" kèm lý do máy trạm trả về.
- Không nhận được biên nhận trong 90 giây: trạng thái là "Không xác minh được", Telegram báo "Chưa thể coi là đã chặn".

### Tự áp lại sau khi máy được bảo vệ khởi động lại (cờ)

```
ACCESS_CONTROL_REAPPLY_MISSING=on     # trong .env của máy chính; bỏ dòng này = tắt (mặc định của mã là tắt)
```

- **Bật** (máy chính đang bật từ 26/12/2026): Agent báo luật của một lệnh chặn đã duyệt không còn thì Manager tự gửi
  lại lệnh đó. Tối đa 3 lần trong 10 phút cho một lệnh; quá số đó thì dừng và ghi "Chưa chặn". Không áp lại lệnh đang
  có yêu cầu gỡ, và không áp lại lệnh đã hết hạn.
- **Tắt:** bản ghi chỉ chuyển thành "Chưa chặn"; muốn chặn lại thì người quản trị bấm chặn.
- Đổi cờ xong phải tạo lại các Manager theo đúng chế độ đang dùng: `docker compose up -d --no-build manager manager2 worker`.

## Sự cố ngày 26/12/2026

**Triệu chứng.** Bấm chặn `172.16.212.3` trên Telegram, bot trả lời như đã chặn; trên máy nạn nhân không có luật nào,
máy tấn công vẫn ping được.

**Nguyên nhân, theo thứ tự xảy ra.**

1. `172.16.212.3` được chặn thật lúc 20:02 ngày 25/12 (biên nhận của Agent: đã áp ở cả hai chiều) và không ai gỡ.
2. Máy nạn nhân sau đó khởi động lại nhiều lần. Luật iptables mất.
3. Agent chỉ báo trạng thái tường lửa định kỳ **khi máy có `nft`** (điều kiện viết từ 30/11; phần iptables thêm ngày
   19/12 không sửa chỗ này). Máy nạn nhân chỉ có iptables nên Manager không bao giờ được báo là luật đã mất, và bản ghi
   giữ nguyên `Đã xác minh / Đã chặn`.
4. Bấm chặn lại: Manager tìm thấy bản ghi đó, **không gửi lệnh nào**. Web trả "đã chặn" sau 0,1 giây; Telegram trả
   "ℹ️ Đang chặn … từ trước — không tạo thêm lệnh mới".

Phần áp luật bằng iptables **không hỏng**, và không phải do thay đổi của đợt "Agent trong LAN" tối 25/12: chặn một địa
chỉ chưa có bản ghi thì luật có thật ở cả `INPUT` và `OUTPUT`.

**Dựng lại (11:24–11:27).** Chặn `203.0.113.230` qua web: 2 luật trên máy nạn nhân. Khởi động lại máy nạn nhân: 0 luật;
80 giây sau Manager vẫn ghi `VERIFIED / BLOCKED`. Chặn lại cùng địa chỉ: "đạt sau 0,1 giây", vẫn 0 luật, vẫn chỉ có 1
lệnh `block_ip` trong cơ sở dữ liệu.

**Đã sửa.**

| Chỗ sửa | Thay đổi |
|---|---|
| `agent/agent.py` | Báo trạng thái tường lửa trên cả máy chỉ có iptables |
| `agent/ip_blocklist.py` | Không có `nft` lẫn `iptables` → `FIREWALL_UNAVAILABLE`; lệnh tường lửa hỏng giữa chừng → gỡ phần đã thêm, trả `APPLY_FAILED`; luật còn một chiều thì áp lại đủ hai chiều |
| `manager/app/services/response/access_control.py` | `reassert_block()`: gửi lại lệnh cũ để hỏi tường lửa thật; cờ tự áp lại; lệnh gỡ hết hạn chờ mà luật vẫn còn thì đóng lệnh gỡ treo (trước đây không gỡ lại được); "đã xác minh" chỉ theo trạng thái tường lửa; ghi đúng `iptables`/`nftables` |
| `manager/app/routers/v1/access_control_router.py`, `services/telegram/alerts.py` | Web và nút Xác nhận trên Telegram dùng `reassert_block()` cho địa chỉ đã có bản ghi; Telegram chỉ báo "Đã chặn xong" khi tường lửa đang chặn |

## Nghiệm thu ngày 26/12/2026 (Agent thật trên máy nạn nhân lab, chế độ chia tải, cờ tự áp lại bật)

| Bài | Kết quả | Bằng chứng |
|---|---|---|
| 1. Chặn `203.0.113.231` qua web | Đạt | Web `VERIFIED / BLOCKED` sau 4,2 s; trên máy nạn nhân `iptables -S` có `-A LARP_BLOCK_IN -s 203.0.113.231/32 … -j DROP` và `-A LARP_BLOCK_OUT -d 203.0.113.231/32 … -j DROP` |
| 2. Gỡ chặn địa chỉ đó | Đạt | `VERIFIED / UNBLOCKED` sau 4,7 s; trên máy nạn nhân còn 0 luật `DROP` cho địa chỉ đó |
| 3. Chặn qua Telegram (🚫 rồi ✅) | **Chờ người bấm** | Mã Telegram đã chạy trong ca kiểm thử; chưa có lần bấm thật sau khi sửa |
| 4. Đổi tên `/sbin/iptables` rồi chặn `203.0.113.234` | Đạt | Web `FAILED / NOT_BLOCKED` sau 0,7 s với lý do `FIREWALL_UNAVAILABLE`; 0 luật; thông điệp Telegram cho bản ghi này là "❌ CHƯA chặn được … IP này hiện không bị chặn". Đã trả lại tên `iptables` |
| 5. Reverse shell thật rồi chặn `172.16.212.3` | **Chờ người bắn** | — |
| 6. Gỡ chặn `172.16.212.3` | **Chờ người bấm** | — |

Thêm ngoài sáu bài:

| Thử | Kết quả | Bằng chứng |
|---|---|---|
| Xóa tay luật trên máy nạn nhân rồi chặn lại `203.0.113.235` | Đạt | Cùng một bản ghi, lệnh `block_ip` thứ hai, biên nhận `applied`; 2 luật có lại sau 6,0 s; ping 2 gói từ máy nạn nhân tới địa chỉ đó thì bộ đếm `LARP_BLOCK_OUT` ghi `pkts=2` |
| Khởi động lại máy nạn nhân khi `203.0.113.235` đang bị chặn, không ai bấm gì | Đạt | Khởi động lại 11:43:04; Agent nối lại 11:43:50, lúc đó 0 luật; 11:44:02 Manager tự gửi lại lệnh; 11:44:03 có lại 2 luật (13 giây sau khi Agent nối lại) |
| Bản ghi cũ sau khi cài Agent mới | Đạt | 10 giây sau khi Agent mới chạy, `203.0.113.230` và `172.16.212.3` tự chuyển thành "Chưa chặn" |

Kiểm thử tự động: `agent/test_ip_blocklist.py` 17 đạt, 1 bỏ qua (5 ca mới cho máy chỉ có iptables); `manager/app/test/test_access_control.py`
27 đạt (11 ca mới); `test_telegram_bot.py` 58 đạt (4 ca mới).

Cả bộ kiểm thử Manager (125 tệp, chạy theo tệp, 12:03–12:21): 1.586 đạt, 10 hỏng, 22 bỏ qua, 2 tệp lỗi nạp, 1 tệp quá hạn
600 giây. Các ca hỏng trùng đúng danh sách có sẵn trước khi sửa (`test_ai_no_time_limit` 1, `test_auth_evidence_pipeline`
2, `test_process_tree_improved` 1, `test_qa_benchmark` 1, `test_reasoning_orchestrator` 4, `test_reconnect_watchdog` 1;
lỗi nạp `test_network_attribution_and_beaconing`, `test_web_attack_rule`; quá hạn `test_risk_analyst_qa_v2`) — không thêm
ca hỏng nào. Bộ kiểm thử Agent: 215 đạt, 1 hỏng có sẵn (`test_agent_features.py`, ca theo dõi đăng nhập SSH; hỏng cả trên
mã chưa sửa), 2 bỏ qua.

**Sau lần laptop mất điện 11:47:38** (pin 0 %, máy lên lại khoảng 11:59; hai máy ảo lab tắt theo): hệ thống tự chạy lại,
máy nạn nhân được bật lại 12:03, Agent nối đường nội bộ lúc 12:03:55 với 0 luật. Chặn `203.0.113.236` qua web: `VERIFIED /
BLOCKED` sau 7,4 s, 2 luật `DROP` trên máy nạn nhân; gỡ: `VERIFIED / UNBLOCKED` sau 9,8 s, còn 0 luật `DROP`. Lượt pytest cả
bộ đang chạy lúc mất điện bị mất và đã chạy lại từ đầu (số ở trên là của lượt chạy lại).

## Bấm "Chặn IP" trên cảnh báo không có địa chỉ (26/12/2026, 13:10)

Lần bắn reverse shell thật lúc 12:34 sinh hai cảnh báo liền nhau: "Webshell Detection on Linux" (12:34:56, bằng chứng chỉ
có tiến trình `sh -c … /dev/tcp/172.16.212.3/4444`) và "High-Confidence Reverse Shell" (12:35:07, có kết nối ra ngoài tới
`172.16.212.3:4444` đã xác minh qua inode). Bấm 🚫 trên cảnh báo đầu thì bot trả "Sự cố này không có IP nguồn hợp lệ để
chặn": đúng với bằng chứng của sự cố đó, nhưng là ngõ cụt với người dùng.

Sửa (cờ `TELEGRAM_BLOCK_RELATED_ENABLED`, mặc định tắt, đang bật trên máy chính): bot chỉ sang sự cố khác trên cùng máy
trong 10 phút quanh đó có địa chỉ chặn được, sự cố có chung PID xếp trước, kèm nút mở bước xác nhận của sự cố ấy. Lệnh
chặn vì thế được ghi dưới đúng sự cố có bằng chứng. Địa chỉ nằm trong dòng lệnh không được dùng, vì dòng lệnh do kẻ tấn
công viết. Gợi ý tự động theo chính sách (`auto_containment`) không đổi.

## Giới hạn

- **Chặn làm phiên đang mở bị treo, không ngắt nó.** Luật `DROP` áp cho mọi gói, kể cả của kết nối đã thiết lập, nên
  reverse shell không gửi và không nhận được gì nữa. Tiến trình và socket vẫn còn trên máy; nếu gỡ chặn trong vài phút,
  phiên đó có thể sống lại nhờ TCP gửi lại. Muốn chấm dứt hẳn thì xử lý tiến trình (⚡ Lệnh Agent) hoặc cô lập máy.
  Telegram ghi số kết nối cũ còn mở trong tin "Đã chặn xong". Chưa thêm bước tự đóng socket: máy nạn nhân lab (kernel
  3.13) không hỗ trợ `ss -K`, nên không có nơi thử thật.
- **Khoảng hở sau khi máy được bảo vệ khởi động lại:** từ lúc máy lên tới khi luật có lại là thời gian Agent khởi động
  cộng khoảng 13 giây (đo một lần). Trong khoảng đó địa chỉ không bị chặn.
- **Khi Agent mất kết nối**, Manager không hỏi được tường lửa; trạng thái hiển thị là của lần xác minh gần nhất.
- **Lệnh chặn và gỡ chặn không tự gửi lại** nếu mất trên đường đi (chủ ý). Sau 90 giây chúng thành "Chưa nhận phản hồi";
  lần báo trạng thái kế tiếp của Agent sẽ đưa bản ghi về đúng thực tế.

## Quay lui Agent trên máy nạn nhân lab

```bash
sh /root/larp-agent-backup-truoc-sua-chan-ip/quay_lui.sh
```

Bản sao lưu gồm hai tệp đã đổi (`agent.py`, `ip_blocklist.py`) và toàn bộ mã Agent trước khi sửa. Mốc git trước khi
sửa: tag `truoc-sua-chan-ip`.
