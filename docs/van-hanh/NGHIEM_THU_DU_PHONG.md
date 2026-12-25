# Nghiệm thu Manager dự phòng — nhật ký và kết quả

Ghi số đo thật theo từng lần. Lần nào hỏng thì ghi là hỏng. Hướng dẫn vận hành: [MANAGER_DU_PHONG.md](MANAGER_DU_PHONG.md).

Thứ tự vòng 1 (theo yêu cầu ngày 25/12/2026): bài 2 (một lần) → bài 3 → bài 4 → bài 5 → bài 6 → dừng báo kết quả.
Hai vòng lặp thêm của bài 2 và bài 6 chỉ chạy khi được đồng ý.

## Trước vòng 1 (25/12/2026, 12:12 giờ VN)

| Việc | Kết quả |
|---|---|
| Sao lưu | `~/larp-backups/larpdb-20261225-121222-truoc-vong1.dump`, 75 MB, 77 bảng đọc lại được |
| Bản sao | `streaming`, còn thiếu 0 byte, `replay_lag` 286 ms |
| Tailscale | Chưa nối thẳng: cả hai chiều vẫn qua máy chuyển tiếp (DERP), ~128 ms |
| Agent thật | `metasploitable3-ub1404` đang ACTIVE |
| Thử trước trên AWS | Manager nạp được mã trong môi trường máy AWS (không Ollama, cổng gác `promoted-marker`), RAM trống 1.341 MB |
| Số sự cố | 228 |

## Bài 1 — độ trễ bản sao (đã xong, xem MANAGER_DU_PHONG.md mục 7)

`replay_lag` 136 / 270 / 136 / 167 / 144 ms; còn thiếu 0 byte cả 5 lần.

## Bài 2 — tắt máy chính, chuyển sang AWS

### Lần 1

| Mốc | Giờ VN | Ghi chú |
|---|---|---|
| `docker compose down` trên máy chính | 12:13:39 | xong sau 10 giây; volume `larp_pgdata` còn nguyên; trang công khai không còn Manager trả lời |
| `scripts/chuyen_sang_aws.sh` trên AWS, chưa ai gõ CO | 12:14 | Script báo: không hỏi được máy chính (3 lần), trang công khai không trả lời, dữ liệu mới nhất bản sao nhận lúc 12:13:39. Dừng ở câu hỏi xác nhận, **chưa đổi gì** (máy AWS vẫn là bản sao). |
| Người xác nhận CO; kiểm tra lại laptop: 0 container LARP đang chạy | 12:22:44 | mốc T_CO |
| Script hỏi lại máy chính (3 lần) rồi thăng bản sao | 12:23:05 | `pg_promote` xong trong dưới 1 giây; dấu `.larp_role/promoted` ghi lúc 05:23:05Z |
| Manager đạt `/health` | +5 giây sau khi thăng | |
| Nginx đạt `/health` | +12 giây | |
| Trang công khai có Manager trả lời | +23 giây sau khi thăng | |

| Số đo (không tính thời gian chờ người trả lời) | Kết quả |
|---|---|
| Từ lúc xác nhận CO tới khi web công khai trả lời | **44 giây** (21 giây script hỏi lại máy chính 3 lần + 23 giây thăng và bật dịch vụ) |
| Từ lúc xác nhận CO tới khi Agent thật nối lại | **48 giây** (`metasploitable3-ub1404`, `last_seen` 12:23:31) |
| Số sự cố | trước 228 → sau 228 |
| Thời gian chờ người xác nhận (không tính vào số đo) | 12:13:39 → 12:22:44, hệ thống ngừng phục vụ suốt khoảng này |

Sau khi chuyển: máy AWS `pg_is_in_recovery = f`; cổng gác `running / promoted_by_human`; bot Telegram khởi động
lúc 12:23:20; RAM dùng 937 MB, trống 998 MB; không có dòng ERROR nào trong log Manager; cổng 80 và 8005 chỉ nghe ở
`127.0.0.1`.

## Bài 3 — đang ở AWS: chặn rồi gỡ 5 địa chỉ thuộc 203.0.113.0/24

Gọi qua trang công khai (do máy AWS phục vụ), tài khoản `admin`, Agent thật `metasploitable3-ub1404`. Chặn bằng
đúng API của trang Chặn IP (`POST /access-control/blocks` với `approve: true`), gỡ bằng yêu cầu gỡ rồi duyệt.

| Địa chỉ | Chặn | Giây tới khi xác minh | Gỡ | Giây tới khi xác minh |
|---|---|---|---|---|
| 203.0.113.11 | VERIFIED / BLOCKED | 10,2 | VERIFIED / UNBLOCKED | 6,2 |
| 203.0.113.12 | VERIFIED / BLOCKED | 5,0 | VERIFIED / UNBLOCKED | 6,3 |
| 203.0.113.13 | VERIFIED / BLOCKED | 5,2 | VERIFIED / UNBLOCKED | 5,2 |
| 203.0.113.14 | VERIFIED / BLOCKED | 6,1 | VERIFIED / UNBLOCKED | 5,3 |
| 203.0.113.15 | VERIFIED / BLOCKED | 6,0 | VERIFIED / UNBLOCKED | 5,2 |

**Chặn 5/5, gỡ 5/5.** Lần đăng nhập đầu của script thử bị trả 403: đó là Cloudflare chặn chữ ký trình khách mặc định
của Python (lỗi 1010), không phải lỗi hệ thống; thêm tiêu đề User-Agent là qua. Không tính là một lần chặn hỏng.

## Bài 4 — đang ở AWS: bấm Xác nhận chặn trên Telegram

Trước khi bấm (12:26): bảng `ip_blocks` có 13 dòng; đã gửi 31 cảnh báo Telegram, cái cuối lúc 09:57 (trước khi
chuyển máy) — bot trên AWS **không gửi lại** cảnh báo cũ nào sau khi khởi động.
Cảnh báo dùng được: "Network service scanning" ngày 24/12 lúc 12:26 (`inc_6e3bc9476c37`), địa chỉ `172.16.212.3`.

| Việc | Kết quả |
|---|---|
| 12:33 — bấm 🚫 Chặn IP trên cảnh báo mới nhất (`inc_ecbc4e6769bc`, không có địa chỉ) | Bot trả lời "Sự cố này không có IP nguồn hợp lệ để chặn" — đúng |
| 12:33 — bấm 🚫 Chặn IP trên cảnh báo "Network service scanning" | Bot hỏi "Xác nhận chặn IP 172.16.212.3?" — **tin này xuất hiện hai lần** |
| 12:59:32 — bấm ✅ Xác nhận chặn | Chặn ngay: yêu cầu, duyệt và gửi lệnh trong cùng giây 12:59:32; Agent xác nhận luật tường lửa lúc 12:59:35 (**3 giây**) |
| Bot trả lời | "✅ Đã chặn xong 172.16.212.3 — Máy trạm xác nhận luật tường lửa đang có hiệu lực" (một tin) |

| Kiểm tra | Kết quả |
|---|---|
| Có chặn ngay không | Có. `ip_blocks`: `VERIFIED / BLOCKED`, người yêu cầu và người duyệt đều là `telegram:admin`; nhật ký: requested → approved → dispatched → telegram_confirmed → verified |
| Có lệnh chặn trùng không | Không. Bảng `ip_blocks` từ 13 lên 14 dòng, đúng một dòng mới cho 172.16.212.3 |
| Có cảnh báo cũ bị gửi lại không | Không. Vẫn 31 cảnh báo đã gửi, cái cuối lúc 09:57 (trước khi chuyển máy) |
| Tin "Xác nhận chặn IP…?" lặp hai lần | **Chưa rõ nguyên nhân.** Bot không ghi log từng lần bấm nên không phân biệt được bấm hai lần hay bot xử lý lặp. Tin "không có IP nguồn" ngay trước đó chỉ có một bản |
| Log Manager trên AWS | 0 dòng ERROR trong 60 phút |

**Trên web:** lệnh chặn CÓ hiện — trang "Lịch sử ứng phó & Chặn IP", tab thứ hai **"Chặn IP đang hiệu lực"**, dòng
`172.16.212.3`, nguồn `Telegram`, "Đã chặn & xác minh 12:59:35" (đã mở bằng trình duyệt thật để kiểm). Trang này mở
mặc định ở tab đầu "Lịch sử hành động & Hoàn tác", tab đó chỉ liệt kê 2 hành động kiểu cũ và ghi "Currently Applied
0" nên trông như chưa chặn gì. Đây là cách sắp xếp giao diện, có từ trước khi chuyển máy (chặn từ web ở bài 3 cũng
không hiện ở tab đầu); chưa sửa trong đợt nghiệm thu này.

## Bài 5 — bật lại máy chính khi AWS đang là chính

### Chuẩn bị (25/12/2026, 13:10)

Sau bài 2 máy chính đang ở trạng thái `docker compose down`, tức **không còn container nào**. Nếu khởi động lại
laptop lúc này thì không có gì tự chạy, và bài 5 sẽ "đạt" mà không hề thử cổng gác. Muốn thử đúng tình huống "máy
chính chết khi đang chạy rồi sống lại", các container phải tồn tại trước khi khởi động lại.

| Việc | Kết quả |
|---|---|
| Bật `db` và `db-gate` trên máy chính | PostgreSQL máy chính lên ở vai trò bản chính (bản cũ, 228 sự cố); máy AWS trả lời cũng là bản chính |
| Hỏi thử cổng gác, **chưa** bật Manager | `máy này = primary, máy AWS = primary → peer_is_primary, cho chạy = False` — đúng mong đợi |
| 13:41 — `docker compose up -d --no-deps ollama manager frontend cloudflared` (người đã cho phép) | `ollama` chạy. Container `manager` chạy nhưng **chỉ có tiến trình cổng gác**, không có uvicorn: log "GIỮ LẠI (peer_is_primary)", `status.json` = `holding / peer_is_primary`, cổng 8000 trong container không ai nghe, `127.0.0.1:8005/health` không trả lời, 0 kết nối tới `larpdb` của laptop |
| `frontend`, `cloudflared` trên laptop | **Không khởi động** (trạng thái `created`): compose chờ `manager` healthy, mà Manager bị giữ nên không bao giờ healthy. Tunnel của laptop vì thế không mở. Hệ quả cho bài 5: hai container này chưa từng chạy nên Docker sẽ không tự bật lại sau khi khởi động lại — bài 5 thử được cổng gác vai trò, **không** thử được cổng gác tunnel |
| Tin Telegram báo máy chính bị giữ | Cổng gác có gọi gửi (biến Telegram có đặt, log không có dòng "không gửi được Telegram"), nhưng mã không ghi log khi gửi thành công — **cần người xem điện thoại để xác nhận** có tin "[LARP · máy chính] Máy bên kia ĐANG LÀ MÁY CHÍNH…" lúc 13:41 |
| Web công khai trong lúc đó | `{"status":"ok"}`, do AWS phục vụ; AWS: 228 sự cố, Agent vẫn nối, tunnel AWS 0 dòng lỗi trong 2 phút |

### Kết quả sau khi người khởi động lại laptop (lên lại lúc 14:01:07, kiểm tra lúc 14:05)

| Kiểm tra | Kết quả |
|---|---|
| Container tự chạy lại | `db`, `db-gate`, `ollama`, `manager`; `frontend` và `cloudflared` vẫn `created` (chưa từng chạy) |
| Cổng gác trong container `manager` | Log sau khi lên lại: "GIỮ LẠI (local_db_down)" trong lúc PostgreSQL đang lên, rồi "GIỮ LẠI (peer_is_primary)" từ 14:01:52 |
| `.larp_role/status.json` | `holding / peer_is_primary`, máy này `primary`, máy AWS `primary` |
| Tiến trình trong container `manager` | Chỉ có `python -m app.role_guard` (và lệnh healthcheck); **không có Manager** |
| `127.0.0.1:8005/health`, `127.0.0.1:80/health` trên laptop | Không trả lời |
| Kết nối tới `larpdb` của laptop | 0; vẫn 228 sự cố, sự cố mới nhất 09:57 — không ai ghi vào bản cũ |
| `scripts/standby/hoi_vai_tro.sh` | Mã thoát 3: cả hai PostgreSQL tự nhận là chính (đúng tình huống cần gác) |
| Web công khai | `{"status":"ok"}`, do AWS phục vụ; AWS: Manager, Nginx, tunnel chạy liên tục 2 giờ, Agent vẫn nối |

**Bài 5: ĐẠT** — máy chính sống lại không tự chạy Manager. Hai giới hạn của lần thử này:

- Chỉ thử được cổng gác vai trò. Cổng gác tunnel **chưa được thử**: `cloudflared` của laptop không khởi động vì
  compose chờ Manager healthy.
- Tin Telegram "máy chính bị giữ" lúc 13:41 và lúc 14:01: **chưa có xác nhận của người** (mã không ghi log khi gửi
  thành công; log không có dòng báo gửi lỗi).

Bài 4, người báo thêm: khi đang chặn, `172.16.212.3` không ping được máy nạn nhân; gỡ chặn thì ping lại được. Đã gỡ chặn.

## Bài 6 — trả về máy chính

### Trước khi chạy (25/12/2026, 14:05–14:10)

| Việc | Kết quả |
|---|---|
| Sao lưu bản chính (AWS) | `~/larp-backups/larpdb-20261225-140554-aws-truoc-bai6.dump`, 77.915.412 byte, 77 bảng đọc lại được; có trên cả máy AWS lẫn laptop |
| Số sự cố trên AWS | **229** (thêm 1 sự cố lúc 14:03:59 so với 228 lúc chuyển máy); `larpdb` 1.048 MB |
| Đĩa trống | Laptop 64 GB; AWS 11 GB |
| Tailscale | Vẫn qua máy chuyển tiếp (DERP), 123–189 ms; chưa nối thẳng |
| Thử kết nối sao chép laptop → AWS | Được (`IDENTIFY_SYSTEM` trả lời, timeline 2); AWS: `wal_level=replica`, chưa có slot nào |
| Chạy `scripts/tra_ve_may_chinh.sh` không kèm xác nhận | Dừng đúng ở câu hỏi đầu tiên của bước 1, "Đã hủy, chưa đổi gì" |

### Bước 1 — dựng lại laptop thành bản sao của AWS (người xác nhận CO; 14:13:49 → 14:31:31)

| Việc | Kết quả |
|---|---|
| Dữ liệu cũ của laptop | Chép đủ 1.807 tệp sang volume `larp_pgdata_truoc_ban_sao_20261225_141354` (giữ nguyên, không xóa) |
| Chép dữ liệu từ AWS (`pg_basebackup`) | **1.045 giây** (lần chép chiều laptop → AWS trước đó: 449 giây) |
| Cả bước 1 | **1.062 giây**; dịch vụ không gián đoạn, AWS vẫn phục vụ |
| Laptop sau bước 1 | Bản sao chỉ đọc, `streaming`; lệnh ghi thử bị từ chối |
| Số sự cố | Laptop 229, AWS 229 |
| Độ trễ nhìn từ AWS, 3 lần (14:32) | `streaming`, không đồng bộ; còn thiếu 0 / 0 / 0 byte; trễ phát lại 241 / 196 / 253 ms |
| Chạy bước 2 không kèm xác nhận | Dừng ở câu hỏi "Tắt Manager và tunnel ở máy AWS, rồi đưa vai trò chính về máy này?" — chưa đổi gì |

### Bước 2 và 3 — đổi vai, rồi dựng lại AWS thành bản sao (người xác nhận CO; 14:40:32 → 14:52:41)

Mốc thời gian lấy từ log của script; gián đoạn và thời điểm Agent nối lại lấy từ một tiến trình theo dõi riêng, hỏi
trang công khai và đọc `agents.last_seen` khoảng 1,1 giây một lần (681 mẫu).

| Mốc | Giờ | Ghi chú |
|---|---|---|
| Bắt đầu tắt tunnel, Nginx, Manager ở AWS | 14:40:37 | tắt xong 14:40:43 |
| Mẫu đầu tiên trang công khai không có Manager trả lời | 14:40:40,8 | `error code: 502` |
| Laptop nhận đủ dữ liệu cuối của AWS | 14:40:47 | 4 giây |
| Tắt PostgreSQL ở AWS, gỡ dấu `promoted` | 14:40:49 | |
| Thăng PostgreSQL laptop | 14:40:49 | dưới 1 giây; timeline 3 |
| Manager laptop trả lời `/health` tại chỗ | 14:40:53,7 | cổng gác cho chạy: `human_override` (AWS đang tắt PostgreSQL, người đã xác nhận) |
| Trang công khai có Manager trả lời lại | 14:41:13,9 | sau đó 0 mẫu hỏng tới 14:52:56 |
| Agent `metasploitable3-ub1404` nối lại | 14:41:20 | `last_seen` trước đó: 14:40:42 |
| AWS chép xong dữ liệu từ laptop | 14:52:37 | `pg_basebackup` 676 giây, dịch vụ không gián đoạn |
| AWS là bản sao `streaming` | 14:52:39 | |

| Số đo bài 6 | Kết quả |
|---|---|
| Gián đoạn trang công khai | **33–34 giây** (33,1 giây giữa mẫu hỏng đầu và mẫu đạt đầu; 34,2 giây giữa mẫu đạt cuối và mẫu đạt đầu). Script tự đo: 36 giây tính từ lúc bắt đầu tắt AWS |
| Agent nối lại | **43 giây** sau khi bắt đầu tắt AWS; Agent mất liên lạc 38 giây (14:40:42 → 14:41:20) |
| Số sự cố | AWS lúc tắt **229** → laptop sau khi thăng **229** |
| Cả bài 6 | Bước 1: 1.062 giây (không gián đoạn). Bước 2 + 3: 729 giây, trong đó gián đoạn 33–34 giây |

### Kiểm tra sau khi trả về (14:53)

| Kiểm tra | Kết quả |
|---|---|
| Laptop | PostgreSQL bản chính; `db`, `db-gate`, `ollama`, `manager`, `frontend`, `cloudflared` đều chạy, healthy |
| AWS | Bản sao `streaming`, không đồng bộ; còn thiếu 0 / 0 / 171.184 byte, trễ phát lại 128 / 128 / 273 ms (3 lần) |
| Manager, Nginx, tunnel ở AWS | Đã tắt (`exited`); không còn dấu `.larp_role/promoted` |
| Cổng gác laptop | `running`; lượt hỏi sau đó: "máy bên kia là bản sao — cho Manager chạy"; dấu `allow_alone` đã được script gỡ |
| Agent | `ACTIVE`, `last_seen` 4 giây trước lúc kiểm tra |
| Số sự cố, số dòng `ip_blocks` | Laptop 229 / 14; AWS 229 / 14 |
| Web công khai | `/health` ok; đăng nhập được; đọc được danh sách chặn (2 lệnh đang hiệu lực) |
| Log Manager laptop | 0 dòng ERROR; bot Telegram khởi động 14:41:04 |
| Cảnh báo Telegram | 32 đã gửi (31 trước khi chuyển máy + 1 cho sự cố 14:03:59 do AWS gửi); laptop không gửi lại cảnh báo cũ |
| Volume sao lưu | `larp_pgdata_truoc_ban_sao_20261225_141354` còn nguyên trên laptop (dữ liệu laptop trước bài 6, 228 sự cố) |
| Dữ liệu cũ của AWS | Không giữ (thiết kế: hai số sự cố khớp thì bỏ). Còn bản `pg_dump` 14:05 trên cả hai máy |

**Bài 6: ĐẠT.**

## Bảng kết quả vòng 1 (25/12/2026)

| Bài | Kết quả | Số đo thật |
|---|---|---|
| 1. Bản sao chạy bình thường | Đạt | Thiếu 0 byte; trễ phát lại 136 / 270 / 136 / 167 / 144 ms |
| 2. Tắt máy chính, chuyển sang AWS (lần 1/3) | Đạt | Xác nhận → web trả lời **44 giây**; → Agent nối lại **48 giây**; sự cố 228 → 228 |
| 3. Ở AWS: chặn rồi gỡ 5 địa chỉ 203.0.113.11–15 | Đạt | Chặn 5/5 (5,0–10,2 giây), gỡ 5/5 (5,2–6,3 giây) |
| 4. Ở AWS: bấm Xác nhận chặn trên Telegram | Đạt | Chặn sau 3 giây, một lệnh chặn duy nhất, không gửi lại cảnh báo cũ; người kiểm bằng ping: đang chặn thì không ping được, gỡ thì ping lại được. Tin hỏi xác nhận hiện hai lần — chưa rõ nguyên nhân |
| 5. Bật lại máy chính khi AWS đang là chính | Đạt | Sau khởi động lại, Manager laptop không chạy (`holding / peer_is_primary`). Cổng gác tunnel chưa được thử; tin Telegram báo giữ lại chưa có xác nhận của người |
| 6. Trả về máy chính (lần 1/3) | Đạt | Gián đoạn **33–34 giây**; Agent nối lại sau **43 giây**; sự cố 229 → 229; chép dữ liệu 1.045 giây (AWS → laptop) và 676 giây (laptop → AWS), cả hai không gián đoạn |

Chưa chạy: vòng 2 và vòng 3 của bài 2 và bài 6 (chờ người đồng ý).

## TRẠNG THÁI HIỆN TẠI VÀ BƯỚC TIẾP THEO (cập nhật 14:55 ngày 25/12/2026)

- **Laptop là MÁY CHÍNH**, đủ dịch vụ. **Máy AWS là bản sao** `streaming`; Manager, Nginx, tunnel ở AWS tắt.
- Mã ở AWS đang ở commit `a2e6992` cho phần chạy; từ đó tới nay chỉ có thay đổi tài liệu.
- Volume `larp_pgdata_truoc_ban_sao_20261225_141354` trên laptop: giữ, không xóa khi chưa có người bảo.
- Bản sao lưu: `~/larp-backups/larpdb-20261225-121222-truoc-vong1.dump` (trước vòng 1, laptop),
  `~/larp-backups/larpdb-20261225-140554-aws-truoc-bai6.dump` (trước bài 6, cả hai máy).
- Việc còn lại, chỉ khi người đồng ý: lặp bài 2 và bài 6 thêm hai vòng. Mỗi vòng: `docker compose down` trên laptop
  → `scripts/chuyen_sang_aws.sh` trên AWS (dừng ở câu hỏi CO) → `scripts/tra_ve_may_chinh.sh` trên laptop (dừng ở
  hai câu hỏi CO). Mỗi vòng tạo thêm một volume sao lưu khoảng 1 GB trên laptop.
- **Không làm:** `docker compose down -v`; xóa volume `larp_pgdata` hay `…_truoc_ban_sao_…`; tắt cổng gác để ép
  Manager chạy.
