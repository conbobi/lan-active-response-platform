# Nghiệm thu chia tải hai Manager — nhật ký đo

Mỗi lần đo một dòng. Giờ ghi theo giờ máy chính (UTC+7) trừ khi ghi rõ UTC. Hướng dẫn vận hành:
[CHIA_TAI.md](CHIA_TAI.md).

## TIẾN ĐỘ VÀ BƯỚC TIẾP THEO

- **Trạng thái lúc ghi (25/12/2026, 21:30):** hệ thống thật đang ở chế độ **chia tải** (bật lại lúc 20:51 để nghiệm
  thu trang "Máy chủ và dự phòng", người giao việc dặn để nguyên). Laptop là máy chính, AWS là bản sao streaming,
  Manager ở AWS tắt.
- **Đã xong:** Giai đoạn 0–4 và bài 1 đến 8, tất cả đạt; trang "Máy chủ và dự phòng"
  ([TRANG_MAY_CHU.md](TRANG_MAY_CHU.md)); chép image và mã mới sang AWS (mục cuối tệp này).
- **Đang dừng ở:** chờ người giao việc trả lời trước khi làm bài 9 (chuyển sang AWS rồi trả về ở chế độ hai Manager).
- **Bật lại chia tải khi cần:** `scripts/chia_tai.sh bat` (lần đo 18:58: web gián đoạn 17–21 giây, Agent nối lại sau 28 giây).
- **Quay lui bất cứ lúc nào:** `scripts/chia_tai.sh tat`. Mốc mã: tag `truoc-load-balancer` (commit `a0f1880`).
  Sao lưu: `~/larp-backups/larpdb-20261225-164612-truoc-load-balancer.dump` (77.610.004 byte, 77 bảng đọc lại được).

## Giai đoạn 0 — trạng thái trước khi sửa (25/12/2026)

### 0.1 Vai trò hai máy (16:45)

| Kiểm tra | Kết quả |
|---|---|
| PostgreSQL laptop | bản chính |
| PostgreSQL AWS | bản sao, đang streaming, thiếu 0 byte, trễ phát lại 233 ms |
| Số sự cố | laptop 229, AWS 229 |
| Manager, Nginx, cloudflared ở AWS | tắt (exited) |

### 0.2 Mốc chặn rồi gỡ 5 địa chỉ qua web, một Manager

Gọi qua Nginx (`http://127.0.0.1`), Agent thật `metasploitable3-ub1404`, bắt đầu 16:51:04, bằng
`scripts/chia_tai/thu_chan_go.py --dau 21 --so 5`. Thời gian tính từ lúc gọi API tới khi trạng thái là VERIFIED.

| Địa chỉ | Chặn | Gỡ | Số lệnh `block_ip` / `unblock_ip` trong bảng `commands` |
|---|---|---|---|
| 203.0.113.21 | 5,8 s | 10,2 s | 1 / 1 |
| 203.0.113.22 | 10,4 s | 10,5 s | 1 / 1 |
| 203.0.113.23 | 11,0 s | 10,1 s | 1 / 1 |
| 203.0.113.24 | 10,0 s | 10,5 s | 1 / 1 |
| 203.0.113.25 | 10,3 s | 10,4 s | 1 / 1 |

Chặn 5/5, gỡ 5/5, mọi lệnh ở trạng thái SUCCESS. Không có header `X-Manager` (đúng: chế độ một Manager không gửi).

### 0.3 Mốc pytest trước khi sửa

Chạy từng tệp `manager/app/test/test_*.py` (4 tệp một lúc, mỗi tệp một bản SQLite riêng, giới hạn 600 giây một tệp)
trên một bản mã sạch lấy đúng tại tag `truoc-load-balancer`.

| | Tệp | Đạt | Hỏng | Bỏ qua | Lỗi nạp tệp | Tệp quá giờ |
|---|---|---|---|---|---|---|
| Mốc tại tag | 118 | 1.427 | 10 | 52 | 2 | 1 |

- 10 ca hỏng có sẵn: `test_reasoning_orchestrator` 4, `test_auth_evidence_pipeline` 2, `test_ai_no_time_limit` 1,
  `test_process_tree_improved` 1, `test_reconnect_watchdog` 1, `test_qa_benchmark` 1.
- 2 tệp không nạp được: `test_network_attribution_and_beaconing`, `test_web_attack_rule`.
- 1 tệp quá 600 giây: `test_risk_analyst_qa_v2` (tệp vốn hay treo).
- Ghi chú cách đo: lượt đầu trên bản mã sạch báo 1.424 đạt / 13 hỏng vì bản đó thiếu tệp mô hình `.gguf` (tệp không
  nằm trong git); hai tệp bị ảnh hưởng (`test_ai_http_triage_regression`, `test_fix_kill_process_and_db_pool`) chạy
  lại với tệp mô hình thì đạt hết, nên mốc là 1.427 / 10. 52 ca bỏ qua ở mốc gồm 30 ca bỏ qua vì cùng lý do đó.

## Giai đoạn 1–3 — kiểm thử trước khi bật

### Pytest sau khi sửa

| Lượt | Tệp | Đạt | Hỏng | Bỏ qua | Lỗi nạp tệp | Tệp quá giờ |
|---|---|---|---|---|---|---|
| Cờ tắt (mặc định) | 121 | 1.497 | 10 | 22 | 2 | 1 |
| `LARP_SHARED_PRESENCE=1` | 121 | 1.497 | 10 | 22 | 2 | 1 |

Cả hai lượt chạy trên mã cuối cùng (sau lần sửa ghi ở dưới), lần lượt từng lượt.

- Ở cả hai lượt, 10 ca hỏng, 2 tệp không nạp được và 1 tệp quá giờ **trùng đúng** với mốc. Số đạt tăng 70 so với
  mốc: 40 ca mới (`test_shared_presence` 15, `test_ha_modes` 18, `test_cluster_events` 7) và 30 ca ở mốc bị bỏ qua do
  thiếu tệp mô hình.
- `test_qa_benchmark` có một ca đo thời gian (`< 1,0 s`) hỏng thêm khi máy đang bận chạy 4 tệp song song (lượt cờ bật:
  1,9 s); chạy riêng tệp đó thì chỉ còn đúng 1 ca hỏng có sẵn. Bảng tính theo lần chạy riêng.
- **Lỗi tìm thấy và đã sửa nhờ lượt cờ bật:** lần chạy cờ bật đầu tiên có 4 tệp treo quá 600 giây
  (`test_http_response_assist`, `test_jwt_auth_and_sessions`, `test_network_module`,
  `test_response_phase2_verification`). Nguyên nhân: khi endpoint của Agent bị hủy đúng lúc đang xóa dòng presence,
  thao tác cơ sở dữ liệu bị cắt ngang và để lại một kết nối đóng dở. Đã sửa: bước dọn dẹp chạy trong task riêng được
  che chắn, và vòng làm mới presence dừng êm lúc tắt thay vì bị hủy ngang. Sau khi sửa, 4 tệp đó đạt (56 ca) và có
  thêm 2 ca kiểm thử cho đúng tình huống này.

### Cấu hình

| Kiểm tra | Kết quả |
|---|---|
| `nginx -v` trong container `frontend` | nginx/1.31.11 (hỗ trợ `resolve` trong upstream, cần ≥ 1.27.3) |
| `nginx -t` với `frontend/nginx.ha.conf` (container tạm, không mạng) | `syntax is ok`, `test is successful` |
| `docker compose -f docker-compose.yml -f docker-compose.ha.yml config` | hợp lệ; `manager` giữ cổng 8005, `manager2`/`worker`/`migrate` không mở cổng; đủ hai khóa dùng chung |
| `docker-compose.standby.yml` trên AWS | không đổi; `.env` của AWS không có `COMPOSE_FILE` |

### Diễn tập trên stack tạm (17:11–17:15)

Không phải nghiệm thu. Stack tách biệt: PostgreSQL tạm trong RAM, mạng Docker riêng, không mở cổng, Agent **giả lập**
(một đoạn mã gửi heartbeat), không đụng `larpdb`. Mục đích: thử mã trên PostgreSQL thật trước khi bật. Đã gỡ sạch.

| Việc thử | Kết quả |
|---|---|
| `migrate` trên cơ sở dữ liệu trống | tạo 77 bảng, thoát mã 0 |
| Ba tiến trình khởi động | `manager` 3 s, `manager2` 1 s, `worker` 1 s tới `/health`; worker giữ khóa việc nền; 3 kết nối LISTEN |
| `/health` 200 lần qua Nginx | `manager` 100, `manager2` 100 |
| Đăng nhập một lần, gọi API 20 lần | 200 ở cả hai Manager (10 / 10) |
| Chặn 20 địa chỉ qua Nginx | 20/20 DISPATCHED (10 yêu cầu rơi vào Manager không giữ Agent); Agent nhận 20 lệnh cho 20 địa chỉ, không lệnh nào hai lần |
| Agent nối thêm vào Manager kia khi kết nối cũ còn mở | kết nối cũ bị đóng mã 1012, nhận 0 lệnh; kết nối mới nhận đúng 1 lệnh; dòng presence của kết nối mới còn nguyên |
| Tin dashboard sang Manager kia (`LARP_CLUSTER_EVENTS=1`) | trình duyệt nối mỗi Manager đều nhận tin của Manager kia; tin chuyển tiếp không chứa nội dung |
| Một Manager, **mọi cờ tắt**, mã mới (18:27, stack tạm khác) | khởi động đúng thứ tự cũ (tạo bảng → dữ liệu gốc → việc nền), `/health` sau 4 s; không có khóa việc nền, không có kết nối LISTEN, không có dòng presence, không có header `X-Manager` |
| `docker kill` Manager đang giữ Agent | 334 yêu cầu web trong 45 giây, 0 lỗi; Agent giả lập nối lại sau 1 giây (nó thử lại mỗi giây, Agent thật có nhịp riêng); sau đó chặn 10/10 |

## Sự việc 18:29 — Agent máy nạn nhân bị đánh dấu "đã gỡ", và cách khôi phục

**Sự việc.** Lúc 18:29:28 (11:29:28 UTC) có một lệnh `POST /api/v1/agents/cleanup-offline` gọi từ trình duyệt, trang
"Máy trạm" (log Nginx: Chrome, trang nguồn `/agents`). Lúc đó hai máy lab đang tắt từ 17:48, nên cả 5 Agent đều quá
hạn offline và cùng bị đánh dấu "đã gỡ" (`decommissioned_at = 11:29:28.317339 UTC`), kể cả `metasploitable3-ub1404`.
Khi máy nạn nhân được bật lại, Agent nối về Manager lúc 18:35:53 và telemetry vẫn được xử lý, nhưng mỗi heartbeat chỉ
nhận trả lời "Agent decommissioned": `last_seen` không được cập nhật, máy vẫn hiện DEAD, không lệnh nào được giao.

**cleanup-offline đã đổi gì trên Agent này.** Mã (`AgentService.delete_offline_agents`) chạy đúng một câu `UPDATE` trên
bảng `agents`; bảng này không có trigger; không dòng nhật ký cấu hình nào được ghi. So dòng hiện tại với bản sao lưu
16:46:

| Cột | Bản sao lưu 16:46 | Trước khi khôi phục (18:55) | Do cái gì đổi |
|---|---|---|---|
| `decommissioned_at` | rỗng | 11:29:28.317339 UTC | **cleanup-offline** |
| `updated_at` | 09:46:08 UTC | 11:29:28.318920 UTC | **cleanup-offline** (dấu "sửa lần cuối", ORM tự đặt) |
| `status` | ACTIVE | DEAD | việc quét Agent chết lúc 17:48:51, sau khi máy ảo tắt — không phải cleanup |
| `last_seen`, `cpu`, `ram` | 09:46:08 UTC… | 10:48:12 UTC… | heartbeat bình thường cho tới lúc máy ảo tắt |

Các cột khác (`id`, `hostname`, `ip_address`, `mac_address`, `disk`, `is_isolated`, `created_at`,
`criticality_override`) không đổi. Bảng `agents` không chứa token; token của Agent không bị đụng tới.

**Khôi phục (18:56).** Sao lưu trước: `~/larp-backups/larpdb-20261225-185551-truoc-khoi-phuc-agent.dump` (77.360.718
byte, 77 bảng đọc lại được). Sau đó chạy đúng một câu, có điều kiện khớp giá trị do cleanup đặt:

```sql
update agents set decommissioned_at = null
 where id = 'metasploitable3-ub1404' and decommissioned_at = '2026-12-25 11:29:28.317339+00';   -- UPDATE 1
```

`updated_at` không hoàn lại bằng tay: giá trị cũ chính xác (lúc việc quét đánh DEAD) không còn lưu ở đâu, và heartbeat
đầu tiên sau khi khôi phục tự ghi đè nó. Bốn Agent còn lại (`agent-ws-002`, `hacker`, `ip-172-31-32-238`,
`win-dc7375a80f2a46c7`) giữ nguyên là đã gỡ. Trong 3 giây sau câu lệnh, Agent chuyển ACTIVE, `last_seen` cập nhật mỗi
5 giây; API `/api/v1/agents` qua Nginx trả `metasploitable3-ub1404 active / online`.

**Điều cần nhớ.** Trong mã không có đường nào bỏ dấu "đã gỡ" (không API, không nút). Bấm "dọn máy offline" khi một
Agent chỉ mất kết nối tạm thời là mất Agent đó cho tới khi có người sửa cơ sở dữ liệu như trên. Chưa sửa mã.

### Chặn rồi gỡ 5 địa chỉ sau khi khôi phục — vẫn một Manager (18:56:55)

| Địa chỉ | Chặn | Gỡ | Số lệnh `block_ip` / `unblock_ip` |
|---|---|---|---|
| 203.0.113.31 | 3,6 s | 5,2 s | 1 / 1 |
| 203.0.113.32 | 5,6 s | 5,7 s | 1 / 1 |
| 203.0.113.33 | 5,8 s | 5,3 s | 1 / 1 |
| 203.0.113.34 | 6,3 s | 5,5 s | 1 / 1 |
| 203.0.113.35 | 5,8 s | 5,4 s | 1 / 1 |

Chặn 5/5, gỡ 5/5, tất cả VERIFIED, mọi lệnh SUCCESS. Điều kiện để bật chia tải (người giao việc đặt ra) đã đạt.

## Bật chia tải trên hệ thống thật (25/12/2026, 18:58)

`scripts/chia_tai.sh bat`, người giao việc đã trả lời CO. Ước lượng trước đó: web 20–40 giây, Agent dưới 1 phút.

| Mốc | Giờ |
|---|---|
| Lệnh bắt đầu | 18:58:44 |
| `migrate` chạy (Manager cũ vẫn phục vụ) | 18:58:48 → 18:58:53 |
| Lần gọi `/health` qua Nginx cuối cùng còn đạt | 18:58:47,3 |
| `manager`, `manager2`, `worker` khởi động xong (log "startup complete") | 18:58:57 |
| Nginx mới khởi động | 18:59:04 |
| Yêu cầu đầu tiên từ tên miền công khai được Nginx mới phục vụ (HTTP 200) | 18:59:08,1 |
| Heartbeat cuối của Agent trước khi ngắt → heartbeat đầu sau khi nối lại (vào `manager2`) | 18:58:41,8 → 18:59:16,0 |
| Script báo xong | 18:59:20 (34 giây) |

- **Web gián đoạn: khoảng 17–21 giây** (18:58:47,3 → Nginx lên 18:59:04; yêu cầu thật đầu tiên được phục vụ lúc 18:59:08,1).
- **Agent: nối lại sau 28 giây** kể từ lúc Manager cũ bị dừng (18:58:47 → 18:59:15,9); khoảng trống heartbeat 34,1 giây.
- Số sự cố trước và sau: 229 / 229.
- **Hỏng trong lúc đo:** tiến trình theo dõi mỗi giây (`scripts/chia_tai/theo_doi.sh`) tự dừng lúc 18:58:48 vì `curl` trả mã
  7 khi Nginx đang được tạo lại. Vì vậy các mốc trên lấy từ log Docker, log Nginx và bảng `agent_history`, không phải từ
  vết mỗi giây. Đã sửa script (lỗi `curl` không còn dừng vòng theo dõi); lần đo kế tiếp (bật LISTEN/NOTIFY) chạy đủ.

## Giai đoạn 4 — tin thời gian thực

**Cách đo.** Mở `/ws/dashboard` thẳng vào từng Manager (trong mạng Docker) trong 45 giây, đếm tin theo loại; trong lúc
đó chặn rồi gỡ một địa chỉ thử qua Nginx. Chỉ đếm loại tin, không ghi nội dung.

| Lần | `LARP_CLUSTER_EVENTS` | Agent ở | Địa chỉ thử | Tin tới trình duyệt ở `manager` | ở `manager2` |
|---|---|---|---|---|---|
| 19:00:38 | 0 (tắt) | `manager2` | 203.0.113.36 | **1** (ACCESS_CONTROL_UPDATED 1, ACTIVITY_UPDATED 0) | 12 (5 + 7) |
| 19:03:26 | 1 (bật) | `manager` | 203.0.113.37 | 12 (5 + 7) | 13 (6 + 7) |

- **Có mất tin khi tắt:** trình duyệt nối vào Manager không giữ Agent chỉ nhận 1 trên 12 tin. Vì vậy đã bật
  `LARP_CLUSTER_EVENTS=1` (dòng trong `.env` máy chính, 19:01:51–19:02:55), tạo lại lần lượt `manager2`, `manager`,
  `worker` (mỗi cái healthy sau 11–12 giây). Trong lúc đó 79 lần gọi `/health` mỗi giây: 0 lỗi, trang công khai 0 lần hỏng;
  Agent tự chuyển sang Manager còn lại trong khoảng 7 giây mỗi lần.
- **Sau khi bật:** hai bên nhận 12 và 13 tin. Chênh 1 tin ACCESS_CONTROL_UPDATED: kênh giữa hai Manager gộp các mã trùng nhau
  trong 150 ms thành một (theo thiết kế; đây là tin "hãy tải lại", không mang dữ liệu). Chưa truy từng tin để khẳng định
  đúng tin nào bị gộp.
- Kênh chỉ chở mã sự kiện (loại tin, mã Agent, mã job), không chở nội dung sự cố.

**Tiến trình soạn luật (SSE), 19:05:04, cờ bật.** Tạo một job soạn luật thật trên `manager2` (mô tả công khai về
redis-server sinh shell, không có dữ liệu sự cố), nghe `/rule/job/<id>/stream` trên cả hai Manager:

| Sự kiện | `manager` (không chạy job) | `manager2` (chạy job) |
|---|---|---|
| `snapshot` | 3 | 1 |
| `step` | 2 | 9 |
| `status` | 1 | 3 |
| `draft` / `validation` | 0 / 0 | 1 / 1 |
| `done` | 1 (sau 36,9 s) | 1 (sau 36,8 s) |

Người xem ở Manager kia nhận được tiến trình và kết thúc cùng lúc, nhưng thô hơn: thay vì từng bước, họ nhận ảnh chụp
trạng thái job đọc lại từ cơ sở dữ liệu. **Chưa đo SSE khi cờ tắt.** Job thử để lại: `b0e43b7b…` (nháp chờ duyệt,
luật chưa bật).

## Giai đoạn 5 — nghiệm thu với Agent thật

| Bài | Kết quả |
|---|---|
| 1. `/health` 200 lần qua Nginx | **Đạt** (19:06:08): `manager` 100, `manager2` 100, cả 200 lần HTTP 200. Qua tên miền công khai 40 lần: 20 / 20 |
| 2. Chặn rồi gỡ 40 địa chỉ | **Đạt** (19:06:28–19:19:07, 203.0.113.41–80): chặn 40/40, gỡ 40/40, tất cả VERIFIED; mỗi địa chỉ đúng 1 lệnh `block_ip` và 1 lệnh `unblock_ip`, đều SUCCESS. Chi tiết từng lần ở dưới |
| 3. `docker kill` Manager đang giữ Agent, 5 lần | **Đạt** (19:19:19–19:23:03): 0 yêu cầu web lỗi ở cả 5 lần; Agent nối lại sau 8,5 / 17,1 / 10,5 / 9,1 / 8,4 giây. Chi tiết ở dưới |
| 4. Bật lại Manager vừa chết, chặn 40 địa chỉ | **Đạt** (19:23:27–19:37:14, 203.0.113.81–120, ngay sau lần giết thứ 5): chặn 40/40, gỡ 40/40, tất cả VERIFIED; mỗi địa chỉ đúng 1 lệnh chặn và 1 lệnh gỡ, đều SUCCESS. Chặn 6,6–11,2 s (trung vị 10,4), gỡ 10,1–10,6 s (trung vị 10,3). Agent ở `manager2`; yêu cầu chia `manager` 1.366 / `manager2` 1.376 |
| 5. Sự cố thật, Telegram | **Đạt** (bắn 19:49–19:54, bấm Xác nhận 20:02:31): 6 sự cố thật, mỗi sự cố đúng 1 cảnh báo; bấm Xác nhận thì lệnh được gửi sau 33 ms, Agent xác minh sau 10,3 s; đúng 1 lệnh `block_ip`. Chi tiết ở mục "Bài 5" |
| 6. Khởi động lại từng Manager rồi worker | **Đạt** (19:37:26–19:38:55): đăng nhập một lần, gọi `/api/v1/agents` 0,5 giây một lần bằng đúng token đó trong lúc `docker compose restart` lần lượt `manager`, `manager2`, `worker` (mỗi cái healthy sau 11 s): 176 yêu cầu, 176 lần HTTP 200, 0 lần 401, 0 lỗi; số sự cố 229 → 229; Agent chuyển sang Manager còn lại mỗi lần; worker lấy lại khóa việc nền |
| 7. Bản sao ở AWS trong lúc chạy hai Manager | **Đạt** (19:06:31 / 19:07:21 / 19:08:10, trong lúc bài 2 đang chạy): streaming cả 3 lần; thiếu 0 / 0 / 0 byte; trễ do máy chủ tự đo 127 / 127 / 125 ms; trễ đo được gồm cả thời gian hỏi 1.320 / 1.437 / 1.249 ms; số sự cố 229 / 229; Manager, Nginx, tunnel ở AWS vẫn tắt |
| 8. Tắt chia tải, chạy lại bằng file Compose cũ | **Đạt** (20:03:16 tắt; 20:04:44 chặn/gỡ 203.0.113.121–125): chặn 5/5, gỡ 5/5, mỗi địa chỉ đúng 1 lệnh. Chi tiết ở mục "Bài 8" |
| 9. Chuyển sang AWS rồi trả về ở chế độ hai Manager | chưa chạy (cần CO riêng) |
| Chép image mới sang AWS | chưa chạy (cần CO riêng) |

### Bài 2 — từng lần (giây tới khi Agent xác minh)

Chặn 203.0.113.41 → 80: 3,9 · 9,4 · 5,4 · 5,5 · 5,6 · 5,4 · 5,4 · 5,5 · 5,5 · 10,0 · 5,7 · 5,5 · 5,5 · 5,5 · 5,5 · 5,5 · 5,5 ·
15,4 · 10,4 · 10,4 · 10,6 · 10,5 · 10,2 · 10,4 · 10,7 · 10,2 · 10,6 · 10,4 · 10,2 · 10,4 · 10,6 · 10,2 · 10,6 · 10,1 · 10,6 ·
10,3 · 10,7 · 10,3 · 10,2 · 10,4 (nhỏ nhất 3,9, trung vị 10,2, lớn nhất 15,4).

Gỡ 203.0.113.41 → 80: 10,3 · 10,4 · 10,4 · 10,1 · 10,4 · 10,4 · 10,4 · 10,3 · 10,3 · 10,3 · 10,6 · 10,1 · 10,3 · 10,4 · 10,6 ·
10,1 · 10,4 · 10,1 · 10,4 · 10,3 · 10,4 · 10,2 · 10,6 · 10,4 · 10,0 · 10,5 · 10,3 · 10,3 · 10,4 · 10,2 · 10,5 · 10,2 · 10,3 ·
10,4 · 10,3 · 10,5 · 10,5 · 10,5 · 10,5 · 10,3 (nhỏ nhất 10,0, trung vị 10,4, lớn nhất 10,6).

Agent ở `manager` suốt bài này. Yêu cầu web của script chia cho `manager` 1.271 lần và `manager2` 1.265 lần, tức khoảng một
nửa số yêu cầu chặn rơi vào Manager không giữ Agent và vẫn chặn được. Thời gian cùng cỡ mốc Giai đoạn 0 (chặn
5,8–11,0 s, gỡ 10,1–10,5 s): mỗi lần là một hoặc hai nhịp heartbeat 5 giây của Agent.

### Bài 3 — từng lần

| Lần | Giết lúc | Manager bị giết | Yêu cầu web (0,1 s một lần) | Lỗi | Agent nối lại vào Manager kia | Manager bị giết healthy lại |
|---|---|---|---|---|---|---|
| 1 | 19:19:22 | `manager` | 115 | 0 | 8,5 s | 28 s |
| 2 | 19:20:05 | `manager2` | 173 | 0 | 17,1 s | 36 s |
| 3 | 19:20:56 | `manager` | 134 | 0 | 10,5 s | 29 s |
| 4 | 19:21:40 | `manager2` | 102 | 0 | 9,1 s | 29 s |
| 5 | 19:22:24 | `manager` | 96 | 0 | 8,4 s | 27 s |

Yêu cầu web là `/health` qua Nginx; Nginx chuyển sang Manager còn lại nên không lần nào lỗi. Số sự cố sau bài: 229.

### Bài 5 — sự cố thật khi hai Manager chạy (người tự bắn, 19:49–19:54)

| Sự cố | Tạo lúc | Cảnh báo Telegram gửi lúc | Có địa chỉ để chặn |
|---|---|---|---|
| `inc_95a70aa98ba7` Network service scanning (65) | 19:49:26 | 19:49:28 | có — 172.16.212.3 |
| `inc_00f21f48795e` Web service scan (nmap) cổng 5000 (55) | 19:49:39 | 19:49:50 | có — 172.16.212.3 |
| `inc_da86dfa16897` Ddos syn flood (85) | 19:49:44 | 19:49:51 | không |
| `inc_0641aad14f8e` Webshell Detection on Linux (50) | 19:54:32 | 19:54:37 | không |
| `inc_d88da82eafdc` High-Confidence Reverse Shell (74) | 19:54:35 | 19:54:38 | có — 172.16.212.3 |
| `inc_d30e20b21a2e` High Risk Threat Spike (50) | 19:54:35 | 19:54:39 | không |

- **Telegram báo đúng một lần: đạt.** 229 → 235 sự cố, 32 → 38 dòng `telegram_sent_incidents`, không sự cố nào có hai dòng.
  Chỉ `worker` chạy bot; `manager` và `manager2` không đăng ký Telegram.
- **Lần bấm đầu (trước 19:59) không tạo lệnh chặn.** Người thử báo đã bấm chặn, nhưng tới 19:59 không có dòng `ip_blocks`,
  `ip_block_events` hay lệnh `block_ip` nào mới. Bot đã nhận 2 lần bấm kể từ 18:55 (offset `getUpdates` tăng 2), không
  ghi lỗi. Một tiến trình đọc trong container `worker` cho thấy worker thấy Agent online và ba sự cố có địa chỉ đều cho ra
  172.16.212.3. Hai lần bấm đó nhiều khả năng là nút 🚫 Chặn IP (bot hỏi lại) mà chưa bấm ✅ Xác nhận — suy ra từ việc
  lần sau chỉ cần đúng một lần bấm nữa là chặn; không đọc được nội dung chat để khẳng định.
- **Bấm Xác nhận thì chặn ngay, đúng một lệnh: đạt.** Người thử bấm ✅ Xác nhận chặn 172.16.212.3 trên cảnh báo
  `inc_d88da82eafdc` (reverse shell). Offset tăng đúng 1.

  | Mốc | Giờ |
  |---|---|
  | Yêu cầu chặn được tạo (`telegram:admin`) | 20:02:31,345 |
  | Duyệt và gửi lệnh (`telegram:admin`), sự kiện `telegram_confirmed` | 20:02:31,378 – 20:02:31,416 |
  | Agent thực thi và xác minh (chuỗi input, output) | 20:02:41,675 |

  Một dòng `ip_blocks` (VERIFIED / BLOCKED), một lệnh `block_ip` (`cmd_321b51bf…`, SUCCESS). Bot chạy ở `worker`, Agent
  đang nối ở `manager`: lệnh do Manager giữ Agent giao ở nhịp heartbeat kế tiếp. Web (`/access-control/blocks`) hiện
  `172.16.212.3 — VERIFIED — BLOCKED — telegram:admin`.
- **Tin "Xác nhận chặn IP…?" hiện hai lần hay không: chưa có lời của người thử.** Cơ sở dữ liệu không lưu tin bot gửi nên
  không kiểm được từ phía máy. Lỗi này đã thấy một lần ở chế độ một Manager (12:33 ngày 25/12, nghiệm thu dự phòng), tức
  nó không do chia tải sinh ra.
- **Còn lại sau bài:** 172.16.212.3 vẫn đang bị chặn thật trên máy nạn nhân cho tới khi người thử bấm ♻️ Gỡ chặn.
- Log `worker` có 3 dòng `Telegram getUpdates failed: ConnectError` (19:42:11, 19:43:31, 19:57:49); lỗi cùng loại cũng có
  ở chế độ một Manager (18:38:27).

### Bài 8 — tắt chia tải, về một Manager (20:03:16)

`scripts/chia_tai.sh tat`, script báo xong sau 27 giây. Vết theo dõi mỗi giây (76 dòng):

| Mốc | Giờ |
|---|---|
| Lần gọi `/health` qua Nginx cuối cùng còn đạt trước khi tắt | 20:03:23,0 (trang công khai đã hỏng ở lần đo này; lần đạt trước đó 20:03:18,3) |
| `/health` qua Nginx không trả lời | 20:03:23,5 → 20:03:34,6 |
| `/health` đạt lại, cả qua tên miền công khai | 20:03:35,7 |
| Heartbeat cuối của Agent trước khi ngắt → heartbeat đầu sau khi nối lại | 20:03:17,3 → 20:03:41,3 |

- **Web gián đoạn khoảng 12–17 giây; khoảng trống heartbeat của Agent 24 giây.** Số sự cố 235 → 235.
- Sau khi tắt: chỉ còn `manager`, `frontend`, `db`, `db-gate`, `ollama`, `cloudflared`; không còn header `X-Manager`; bảng
  `agent_presence` rỗng; bot Telegram chạy lại trong `manager` (20:03:38) và không gửi lại cảnh báo cũ (vẫn 38 dòng).
  Dòng `LARP_CLUSTER_EVENTS=1` còn trong `.env` nhưng không có tác dụng ở chế độ một Manager (chỉ
  `docker-compose.ha.yml` đọc nó); lần bật chia tải sau sẽ có sẵn kênh sự kiện.

| Địa chỉ | Chặn | Gỡ | Số lệnh `block_ip` / `unblock_ip` |
|---|---|---|---|
| 203.0.113.121 | 5,0 s | 5,5 s | 1 / 1 |
| 203.0.113.122 | 6,7 s | 5,6 s | 1 / 1 |
| 203.0.113.123 | 5,6 s | 5,5 s | 1 / 1 |
| 203.0.113.124 | 7,5 s | 5,3 s | 1 / 1 |
| 203.0.113.125 | 5,3 s | 5,5 s | 1 / 1 |

Chặn 5/5, gỡ 5/5, tất cả VERIFIED và SUCCESS. So với mốc Giai đoạn 0 (chặn 5,8–11,0 s, gỡ 10,1–10,5 s) và lần 18:56
(chặn 3,6–6,3 s, gỡ 5,2–5,7 s): cùng cỡ, mỗi lần là một hoặc hai nhịp heartbeat 5 giây.

### Trạng thái sau bài 8 (20:06)

Laptop là máy chính, chế độ một Manager. AWS là bản sao streaming, thiếu 0 byte, trễ do máy chủ tự đo 462 ms; Manager,
Nginx, tunnel ở AWS tắt. Số sự cố hai máy 235 / 235. Agent `metasploitable3-ub1404` ACTIVE.

## Chép image và mã mới sang AWS (25/12/2026, 21:27)

Người giao việc trả lời CO. Lệnh: `scripts/standby/day_sang_aws.sh` trên laptop, 21:27:44 → 21:28:21 (37 giây), mã
thoát 0. Trước khi chạy có thêm một dòng vào script (commit `538095a`): ghi `manager/.larp_version` trên máy AWS để
trang "Máy chủ và dự phòng" ở đó biết phiên bản mã.

| Kiểm tra | Trước | Sau |
|---|---|---|
| Mã trên máy AWS | `a2e6992` (trước đợt chia tải) | `538095a`, trùng `HEAD` của laptop lúc chép |
| Image `larp-frontend` | `cbd7316b6f3e` | `2fec8caa13f9`, trùng laptop (101 MB, chép 6 giây) |
| Image `larp-manager`, `larp-cloudflared`, `postgres:16-alpine` | đã đúng bản | không chép lại |
| `NETWORK_AGENT_TOKENS`, `JWT_SECRET_KEY`, `OPERATOR_SESSION_KEY` | — | hai máy giống nhau (so bằng mã băm); `.env` quyền 600 |
| Khóa chỉ dành cho máy chính trong `.env` của AWS (`COMPOSE_FILE`, `LARP_CLUSTER_EVENTS`, …) | — | 0 dòng; `LARP_NODE=aws` |
| Container ở AWS | `db`, `db-gate` chạy; `manager`, `frontend`, `cloudflared` exited | y nguyên |
| PostgreSQL ở AWS | bản sao | bản sao, `streaming`; 236 sự cố; 2 dòng `failover_events` |
| Đĩa trống / RAM còn dùng được ở AWS | 11 GB | 11 GB / 1.289 MB |

Độ trễ bản sao sau khi chép (`do_tre_ban_sao.sh`, 21:29:16 / 21:29:22 / 21:29:28): `streaming` 3/3, thiếu 0 byte,
trễ do máy chủ tự đo 131 / 132 / 130 ms (đo được gồm cả thời gian hỏi: 1.368 / 1.173 / 1.097 ms).

Nạp thử mã mới trong môi trường máy AWS bằng một container chạy một lần (`python -c "import app.main"`, không mở
cổng, không nối cơ sở dữ liệu): nạp được; máy tự nhận `aws`, không khai báo thành viên chia tải, cờ dùng chung
presence tắt, phiên bản `538095a`. Sau lần nạp thử các container vẫn như bảng trên. **Chưa kiểm được** API và trang
mới chạy thật trên AWS: muốn kiểm phải bật Manager ở đó, tức là bài 9.

Quan sát cùng lúc, chưa rõ nguyên nhân: 21:29:45, hơn một phút sau khi chép xong, kết nối WebSocket của Agent (qua
Cloudflare, mở từ 21:02) đóng và Agent nối lại sau 2,4 giây, lần này vào `manager2`. Không container nào trên laptop
khởi động lại quanh thời điểm đó.

