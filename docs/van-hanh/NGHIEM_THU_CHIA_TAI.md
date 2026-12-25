# Nghiệm thu chia tải hai Manager — nhật ký đo

Mỗi lần đo một dòng. Giờ ghi theo giờ máy chính (UTC+7) trừ khi ghi rõ UTC. Hướng dẫn vận hành:
[CHIA_TAI.md](CHIA_TAI.md).

## TIẾN ĐỘ VÀ BƯỚC TIẾP THEO

- **Trạng thái lúc ghi (25/12/2026, 19:00):** hệ thống thật vẫn chạy **một Manager**. Laptop là máy chính, AWS là
  bản sao streaming, Manager ở AWS tắt.
- **Đã xong:** Giai đoạn 0, mã Giai đoạn 1–3, mã Giai đoạn 4 để sẵn sau cờ tắt, diễn tập trên stack tạm; khôi phục
  Agent máy nạn nhân sau sự việc 18:29 (mục riêng bên dưới); chặn rồi gỡ 5 địa chỉ ở chế độ một Manager đạt 5/5.
- **Người giao việc đã trả lời CO (18:5x)** cho: `scripts/chia_tai.sh bat` → Giai đoạn 4 → bài 1–8. Bài 5 dừng để
  người tự bắn từ máy tấn công. Sau bài 8 dừng và báo cáo; chưa làm bài 9, chưa chép image sang AWS.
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

## Ước lượng gián đoạn khi bật

Chưa đo. `scripts/chia_tai.sh bat` chạy `migrate` trong lúc Manager cũ vẫn phục vụ, rồi tạo lại `manager` và `frontend`.
Web và Agent gián đoạn trong lúc `manager` được tạo lại: ước lượng **20–40 giây** cho web; Agent nối lại sau đó, ước
lượng trong vòng 1 phút. Căn cứ: lần trả về máy chính ngày 25/12 web gián đoạn 33–34 giây và Agent nối lại sau 43 giây.
Số thật sẽ được đo bằng một tiến trình gọi `/health` mỗi giây lúc bật.

## Giai đoạn 4 — tin thời gian thực

Chưa đo (cần hai Manager chạy thật).

## Giai đoạn 5 — nghiệm thu với Agent thật

| Bài | Kết quả |
|---|---|
| 1. `/health` 200 lần qua Nginx | chưa chạy |
| 2. Chặn rồi gỡ 40 địa chỉ | chưa chạy |
| 3. `docker kill` Manager đang giữ Agent, 5 lần | chưa chạy |
| 4. Bật lại Manager vừa chết, chặn 40 địa chỉ | chưa chạy |
| 5. Sự cố thật, Telegram | chưa chạy |
| 6. Khởi động lại từng Manager rồi worker | chưa chạy |
| 7. Bản sao ở AWS trong lúc chạy hai Manager | chưa chạy |
| 8. Tắt chia tải, chạy lại bằng file Compose cũ | chưa chạy |
| 9. Chuyển sang AWS rồi trả về ở chế độ hai Manager | chưa chạy (cần CO riêng) |
| Chép image mới sang AWS | chưa chạy (cần CO riêng) |
