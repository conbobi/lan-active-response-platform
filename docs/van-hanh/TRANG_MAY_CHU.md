# Trang "Máy chủ và dự phòng" — cách đọc và kết quả nghiệm thu

Cập nhật: 25/12/2026. Trang nằm ở menu **Hệ thống → Máy chủ và dự phòng** (`/system`). Trang **chỉ để xem**:
không có nút chuyển máy, bật tắt chia tải hay khởi động lại. Các việc đó vẫn làm bằng script, có người gõ CO
([MANAGER_DU_PHONG.md](MANAGER_DU_PHONG.md), [CHIA_TAI.md](CHIA_TAI.md)).

## 1. Trang cho biết gì

| Phần | Nội dung | Lấy từ đâu |
|---|---|---|
| Sơ đồ đang chạy | Agent và Quản trị viên → Cloudflare Tunnel → máy chính (Nginx, từng Manager, worker, PostgreSQL) → mũi tên sao chép → máy dự phòng | các mục dưới |
| Thẻ máy này | Vai trò PostgreSQL, chế độ (một Manager / chia tải), từng tiến trình, việc nền, phiên bản mã | `/health` của từng tiến trình (hạn 1 giây), `pg_is_in_recovery()`, khóa việc nền trong `pg_locks` |
| Thẻ máy bên kia | Vai trò PostgreSQL, Manager đang chạy hay tắt, thời gian nối | một câu hỏi qua Tailscale bằng tài khoản sao chép, hạn 2 giây — cùng cách `role_guard.py` hỏi |
| Sao chép dữ liệu | streaming hay không, đồng bộ hay không, số byte bản sao còn thiếu, độ trễ phát lại, số sự cố hai máy | đúng biểu thức của `scripts/standby/do_tre_ban_sao.sh` trên `pg_stat_replication` |
| Bảng Agent | Agent nào ở Manager nào, nối lúc nào, heartbeat còn trong 15 giây hay đã cũ | `agent_presence` + `agents` (chia tải); danh sách kết nối của Manager (một Manager) |
| Nhật ký chuyển máy | 10 lần gần nhất | bảng `failover_events`, do hai script chuyển máy ghi ở bước cuối |
| Nhãn cạnh LIVE | Máy nào đang là máy chính, bản sao trễ bao nhiêu; bấm để mở trang | cùng API, hỏi 15 giây một lần |

Màu: **xanh** đang chạy · **xám** tắt có chủ ý, sẵn sàng bật · **đỏ** lỗi · **vàng** không hỏi được (kèm giờ thử).
Lượt hỏi hỏng thì trang bỏ số của lượt trước, không hiện số cũ như số mới.

Trang tự làm mới 5 giây một lần. Không có việc nền nào được thêm: số liệu chỉ được hỏi khi có người mở trang, và
được giữ tạm 2 giây (máy này) và 5 giây (máy bên kia).

## 2. Những gì trang KHÔNG hỏi trực tiếp (đọc cho đúng)

- **Manager của máy bên kia** được suy từ số kết nối ứng dụng vào PostgreSQL của máy đó (0 kết nối = "tắt, sẵn
  sàng bật"). **Nginx và tunnel của máy bên kia không được hỏi riêng.**
- **Số sự cố của máy bên kia** không đếm trực tiếp được (tài khoản sao chép không đọc được `larpdb`). Trang lấy số
  của máy này rồi kiểm tra bản sao đã phát lại tới vị trí máy chính vừa ghi chưa; chưa tới thì ghi "không hỏi được".
- **Cloudflare Tunnel** và **Nginx** của máy này: xanh khi chính lượt hỏi đó đi qua chúng (theo header của yêu
  cầu). Mở trang trong LAN, không qua tên miền công khai, thì ô tunnel màu vàng.
- **Độ trễ** là số do PostgreSQL tự đo (`replay_lag`). Trang không ghi giao dịch thử như `do_tre_ban_sao.sh`, nên
  không có cột "trễ đo được".
- **Giờ Agent nối** chỉ có ở chế độ chia tải (bảng `agent_presence`); một Manager thì ghi rõ là không ghi.
- **Phiên bản mã** là mã commit do `scripts/ghi_phien_ban.sh` ghi vào `manager/.larp_version`
  (`scripts/chia_tai.sh` tự gọi khi bật, tắt). Sửa mã rồi khởi động lại bằng tay mà không chạy script đó thì số
  này cũ; không có tệp thì trang ghi "không rõ".

## 3. API và bảo mật

`GET /api/v1/system/topology` — chỉ Quản trị viên đã đăng nhập; chỉ có GET. JSON không chứa token, mật khẩu,
chuỗi kết nối hay địa chỉ IP. Danh sách tiến trình lấy từ biến `LARP_CLUSTER_MEMBERS` trong
`docker-compose.ha.yml`. Mã: `manager/app/services/core/topology.py`, `manager/app/routers/v1/system_router.py`,
`frontend/src/pages/SystemTopology.jsx`, `frontend/src/components/layout/TopologyBadge.jsx`.

Bảng `failover_events` (chỉ thêm, có migration `f7a8b9c0d1e2`): `scripts/chuyen_sang_aws.sh` và
`scripts/tra_ve_may_chinh.sh` gọi `log_failover` (trong `scripts/standby/lib.sh`) ở bước cuối. Ghi lỗi chỉ in cảnh
báo. Số giây web gián đoạn là số script tự đo tới lúc trang công khai trả lời; số giây Agent nối lại là heartbeat
đầu tiên sau mốc bắt đầu; không đo được thì để trống và trang ghi "chưa đo". Hai dòng ngày 25/12/2026 được nhập từ
[NGHIEM_THU_DU_PHONG.md](NGHIEM_THU_DU_PHONG.md) với ghi chú "nhập từ nhật ký nghiệm thu".

## 4. Kết quả nghiệm thu ngày 25/12/2026

Sao lưu trước khi thêm bảng: `~/larp-backups/larpdb-20261225-202845-truoc-trang-may-chu.dump` (78 bảng đọc lại
được). Tag trước khi sửa: `truoc-trang-may-chu`.

| Bài | Kết quả | Số đo thật |
|---|---|---|
| 1. Mở trang ở chế độ một Manager | Đạt | Một ô Manager, không có ô Manager 2 và worker; giao diện sáng và tối; 0 lỗi JavaScript; trang tự làm mới 20:38:25 → 20:38:32 |
| 2. Mở trang ở chế độ chia tải | Đạt | Hai ô Manager + worker; bảng Agent: `manager`, nối lúc 21:02:05 — trùng `scripts/chia_tai.sh trang-thai` chạy lúc 21:02:33; việc nền "worker đang giữ khóa" ở cả hai nơi |
| 3. `docker kill` một Manager khi đang mở trang | Đạt (lần 2 sạch; lần 1 lộ một lỗi, đã sửa) | Xem bảng dưới |
| 4. So số sao chép với `do_tre_ban_sao.sh`, 3 lần | Đạt | Trạng thái `streaming` 3/3 ở cả hai; trễ do máy chủ tự đo trang/script: 134/142, 124/124, 122/121 ms; byte còn thiếu: 32.856/0, 0/0, 0/0 |
| 5. Gọi API khi chưa đăng nhập | Đạt | GET, POST, PUT, DELETE không đăng nhập → 401; token sai → 401; qua tên miền công khai → 401; Quản trị viên gọi POST/PUT/PATCH/DELETE → 405 |
| 6. Đọc toàn bộ JSON | Đạt | 2.073 ký tự; không có từ nào trong danh sách cấm (password, secret, token, postgresql, jwt, …), không có chuỗi giống địa chỉ IP, không có chuỗi dài giống khóa |
| 7. Chạy lại pytest | Đạt | 122 tệp: 1.515 đạt, 10 hỏng, 22 bỏ qua, 2 lỗi nạp, 1 tệp hết giờ — trùng mốc (1.497 / 10 / 22 / 2 / 1) cộng 18 ca mới. Sau lượt đó thêm 2 ca cho bản sửa: tệp `test_system_topology.py` 20/20 đạt |
| 8. Chặn rồi gỡ 203.0.113.126–130 | Đạt | Chặn 5/5 (8,3 / 10,2 / 10,3 / 10,4 / 10,4 giây), gỡ 5/5 (10,5 / 10,1 / 10,2 / 10,5 / 10,1 giây); mỗi địa chỉ đúng một `block_ip` và một `unblock_ip`, đều SUCCESS |

Bài 4, ghi chú: lần đầu tôi đăng nhập lại trước mỗi lượt hỏi, chính việc ghi phiên đăng nhập làm trang đọc ra
9.544–20.968 byte trong khi script đọc 0; ba lần trong bảng là sau khi sửa phép đo (đăng nhập một lần). Số byte dao
động theo từng đợt telemetry của Agent nên hai mẫu lấy cách nhau khoảng một giây có thể lệch vài chục KB.

Bài 8, ghi chú: thời gian 8–10 giây dài hơn 5–7,5 giây đo ở chế độ một Manager lúc 20:04 và bằng mức đo ở chế độ
chia tải. Trong lúc chạy bài này không có trình duyệt nào mở trang (không có lượt gọi API mới nào); chưa tìm
nguyên nhân chênh lệch.

Trường hợp "máy AWS đang là máy chính" chỉ kiểm bằng kiểm thử đơn vị (3 ca trong `test_system_topology.py`), không
chuyển máy thật.

### Bài 3 — từng lần

Trình duyệt thật mở trang, đọc trạng thái các ô 0,5 giây một lần. Manager bị giết là Manager đang giữ Agent.

| Lần | Giết lúc | Ô chuyển đỏ lúc | Bật lại lúc | Ô xanh lại lúc | Agent | Ghi chú |
|---|---|---|---|---|---|---|
| 1 | 20:53:26,8 | 20:53:28,0 (1,2 giây) | 20:53:59,0 | 20:54:13,1 (14,1 giây) | sang `manager2` lúc 20:53:47 | **Lỗi:** lượt làm mới 20:53:36 tô đỏ cả `manager2` và `worker` trong khoảng 2,4 giây dù chúng vẫn sống; bảng Agent còn ghi "đang nối" vào Manager đã chết tới 20:53:43 |
| 2 (sau khi sửa) | 20:59:26,9 | 20:59:27,4 (0,5 giây) | 20:59:59,2 | 21:00:12,6 (13,4 giây) | "không nối" ngay, sang `manager2` lúc 20:59:38,9 | Không ô nào bị tô đỏ nhầm |

Nguyên nhân lần 1: trong lượt hỏi ngay sau khi Nginx chuyển yêu cầu khỏi Manager vừa chết, cả ba phép hỏi `/health`
cùng quá hạn 1 giây. Vì sao lượt đó nghẽn thì chưa rõ; không tái hiện được bằng tên không phân giải được. Bản sửa:
từ hai tiến trình cùng không trả lời trong một lượt thì hỏi lại riêng các tiến trình đó một lần rồi mới kết luận
(một tiến trình không trả lời vẫn được tin ngay), và Agent không còn được tính là đang nối vào Manager đã chết. Ở
lần 2 tình huống nghẽn không lặp lại, nên nhánh "hỏi lại" mới được kiểm bằng kiểm thử đơn vị, chưa được dùng thật.

### Bật chia tải cho bài 2 và 3

`scripts/chia_tai.sh bat` lúc 20:51:31, xong sau 28 giây. Web gián đoạn 17 giây (mẫu đạt cuối 20:51:33,9, mẫu đạt
đầu 20:51:50,9); heartbeat của Agent cũ nhất 24 giây. Sau hai bài, hệ thống được để nguyên ở chế độ chia tải.

Trong đợt này Manager của máy chính được khởi động lại 3 lần ở chế độ một Manager (20:29, 20:31, 20:37) và mỗi
Manager một lần ở chế độ chia tải (20:57–20:58) để nạp mã mới; Nginx được tạo lại 4 lần để nạp giao diện mới.

## 5. Chưa làm, chưa kiểm

- Máy AWS đã nhận image và mã có trang này lúc 21:28 ngày 25/12/2026 (commit `538095a`; xem cuối
  [NGHIEM_THU_CHIA_TAI.md](NGHIEM_THU_CHIA_TAI.md)), nhưng trang chưa từng chạy thật ở đó vì Manager của AWS tắt.
  Bảng `failover_events` có ở bản sao vì đi theo sao chép.
- `log_failover` trong hai script chuyển máy mới chạy thử với lệnh ghi giả lập; chưa có lần chuyển máy thật nào
  sau khi thêm (bài 9 chưa chạy).
- Bố cục sơ đồ sau lần chỉnh cuối (21:02) mới được chụp lại ở chế độ chia tải; ảnh chế độ một Manager là của bố cục
  trước đó.
- Tệp `frontend/src/routes/index.jsx` không được nơi nào nạp; route thật nằm ở `frontend/src/App.jsx`. Trang được
  khai báo ở cả hai nơi.
