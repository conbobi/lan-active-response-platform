# Nghiệm thu Agent trong LAN nối thẳng tới máy chủ — nhật ký đo

Mỗi lần đo một dòng. Giờ ghi theo giờ máy chính (UTC+7), ngày 25/12/2026. Giờ viết dạng "22:4x" là lần đo không giữ lại giây chính xác. Hướng dẫn vận hành: [AGENT_LAN.md](AGENT_LAN.md).
Agent thật: `metasploitable3-ub1404` (máy nạn nhân lab, 192.168.0.135 trên `vmnet8`, 172.16.212.4 trên mạng lab).

## TIẾN ĐỘ VÀ BƯỚC TIẾP THEO

- **Trạng thái lúc ghi (23:46):** laptop là máy chính, chế độ chia tải. Cổng TLS nội bộ **bật** ở máy chủ
  (`https://192.168.0.1:443`, container `frontend-lan`) và ở Agent; Agent đang đi **đường nội bộ**, ACTIVE. 238 sự cố.
- **Máy AWS không hỏi được từ khoảng 22:13.** Bản sao ngừng streaming từ lúc đó (mục "Sự việc ngoài kế hoạch"). Hệ quả cho
  đợt này: không Manager nào được khởi động lại, nên **ba tiến trình Manager vẫn chạy mã và cấu hình cũ**.
- **Đã đạt:** bài 3, 6, 7, 8, 10; nửa phía Agent của bài 1, 2, 5.
- **Chưa đạt vì Manager chưa chạy mã mới:** phần hiển thị đường đi ở bài 2 (API và `trang-thai` ghi "chưa ghi đường"),
  nửa phía Manager của bài 5 (Manager vẫn chuyển lệnh, Agent mới là bên từ chối), phần "Manager chạy mã mới" của bài 1.
- **Chưa chạy:** bài 4 (giết Manager lúc này thì nó bị cổng gác giữ), bài 9 (máy nạn nhân không có systemd và `nft`),
  chép image và mã sang AWS.
- **Không quay lui lần nào.** Không cổng tự kiểm nào hỏng.

### Bổ sung ngày 26/12/2026 (sau khi máy AWS hỏi được lại)

Sáng 26/12 máy AWS chạy lại, bản sao `streaming`, thiếu 0 byte. Ba tiến trình Manager được tạo lại lúc 11:05:58 (trong đợt
bật cờ `ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE`, xem [MANAGER_DU_PHONG.md](MANAGER_DU_PHONG.md) mục 5), nên các phần còn nợ
ở trên đã đo được:

| Phần còn nợ | Kết quả | Số đo |
|---|---|---|
| Manager chạy mã và cấu hình mới (bài 1) | Đạt | cả ba container có `LARP_PROTECTED_CIDRS`, `LARP_PROTECTED_HOSTS`; `migrate` đã thêm cột `agent_presence.conn_path` |
| Hiển thị đường đi (bài 2) | Đạt | API `/api/v1/system/topology` trả `path: lan`; `chia_tai.sh trang-thai` ghi "đường NỘI BỘ (LAN) qua manager2" |
| Manager từ chối chặn đường về chính nó (bài 5, phía Manager) | Đạt | `thu_chan_duong_ve.py`: `192.168.0.1`, `104.21.77.59`, `172.67.204.217` đều bị từ chối với HTTP 409 |
| Bài 4: `docker kill` Manager đang giữ Agent (`manager2`, 11:12:04) | **Không đạt nguyên văn** | Agent nối lại sau 11,3 s vào `manager`, nhưng qua **đường công khai**; 119 s sau tự về đường nội bộ (11:14:15). Web: 1/29 lần gọi cổng 80 lỗi, trang công khai 0 lỗi |
| Chép mã và image sang AWS (`day_sang_aws.sh`, 11:15:13 → 11:17:41) | Đạt | 148 s; mã `3477c89`; image `larp-manager` 2.199 MB chép 106 s, `larp-frontend` 101 MB chép 8 s. Sau đó: Manager, Nginx, tunnel ở AWS vẫn tắt; `.env` của AWS không có dòng cờ `ROLE_GUARD_ALONE…`; bản sao `streaming`, thiếu 0 byte 3/3, trễ 142 / 124 / 148 ms |

Lý do bài 4 không đạt nguyên văn: log của Agent ghi "quá 3 giây chưa xong bắt tay TLS và nâng cấp WebSocket". Cùng lúc đó
phép dò từ chính máy chủ tới `https://192.168.0.1/health` hỏng 4 lần trong 15 giây sau lệnh `docker kill`. Đây là hiện
tượng đã ghi ở lab VMware: Docker gỡ hay tạo container mạng bridge làm `vmnet8` đứt vài giây. Phần chọn đường của Agent
làm đúng thiết kế (đường nội bộ không kịp thì đi công khai ngay, 60 giây thử lại, hai lần liên tiếp được thì về). Chưa đo
được trên một mạng LAN thật không qua `vmnet8`.

### Việc cần làm khi máy AWS bật lại, theo thứ tự

```bash
scripts/standby/do_tre_ban_sao.sh              # 1. bản sao streaming lại chưa; chưa thì xem mục "Sự việc ngoài kế hoạch"
scripts/lan_tls.sh bat --co                    # 2. tạo lại Manager: nhận mã ghi đường đi và danh sách địa chỉ bảo vệ
scripts/lan_tls.sh trang-thai                  # 3. Agent phải hiện "đường NỘI BỘ (LAN)"
LARP_USER=… LARP_PASS=… scripts/lan_tls/thu_chan_duong_ve.py --noi-bo 192.168.0.1   # 4. bài 5: MANAGER phải là bên từ chối
scripts/standby/day_sang_aws.sh                # 5. chép mã mới sang AWS (Manager ở AWS vẫn tắt)
```

Bước 2 làm web và Agent gián đoạn khoảng nửa phút (lần bật chia tải 18:58: web 17–21 giây, Agent 28 giây). Dịch vụ
`migrate` chạy trước và thêm cột `agent_presence.conn_path`. Bài 4 làm sau bước 2: `docker kill` Manager đang giữ Agent,
ghi số giây Agent nối lại qua đường nội bộ.

**Trước khi máy AWS hỏi được, không chạy** `docker compose up -d` (không kèm `--no-deps <dịch vụ>`), `docker compose restart`,
`scripts/chia_tai.sh bat|tat`, và không khởi động lại laptop: Manager nào khởi động lại sẽ bị cổng gác vai trò giữ.

### Tắt tính năng và quay lui

| Việc | Lệnh |
|---|---|
| Tắt cổng nội bộ ở máy chủ | `scripts/lan_tls.sh tat` (chỉ gỡ container `frontend-lan`) |
| Tắt đường nội bộ ở Agent, giữ mã mới | trên máy nạn nhân: `sh /root/larp-agent-moi/tat_lan.sh tat` |
| Trả Agent về mã cũ | trên máy nạn nhân: `sh /root/larp-agent-backup-truoc-agent-lan/quay_lui.sh` |
| Mốc mã | tag `truoc-agent-lan` (commit `a5d0890`) |
| Sao lưu | `~/larp-backups/larpdb-20261225-213744-truoc-agent-lan.dump` (77.419.238 byte) |

## Mốc trước khi sửa (21:37)

| Kiểm tra | Kết quả |
|---|---|
| PostgreSQL laptop | bản chính |
| PostgreSQL AWS | bản sao, đang streaming |
| Chế độ | chia tải (`manager`, `manager2`, `worker`) |
| Sao lưu | `pg_dump` ở trên; tag `truoc-agent-lan` |

## Sự việc ngoài kế hoạch

| Giờ | Sự việc | Do đâu | Đã làm gì |
|---|---|---|---|
| ~22:13 | Máy AWS mất liên lạc: Tailscale báo offline, cổng 22 công khai không trả lời, tiến trình gửi WAL trên laptop ghi "terminating due to replication timeout" lúc 22:14:08 | Chưa rõ. Xảy ra trước khi tôi đổi gì trên hệ thống thật (lúc đó mới có tệp chứng chỉ, `nginx -t` trong container tạm không mạng, và pytest) | Không tự bật máy AWS (việc của người dùng). Không khởi động lại Manager nào |
| 22:13:59 | Hai máy ảo lab nhận lệnh tắt mềm từ giao diện VMware; cùng phút đó Chrome và Chromium bị đóng (22:13:27, 22:13:49) rồi Chrome mở lại 22:14:40 | Nhiều khả năng có người thao tác tại laptop; chưa xác nhận | **Tôi bật lại máy nạn nhân lúc 22:16:07, không giao diện** (`vmrun -T ws start …/MetaSploitable3-UB1404.vmx nogui`). Máy hacker để tắt |
| 23:23–23:25 | Lần bật đầu của thiết kế container riêng: `frontend-lan` nằm ở mạng Docker `larp_default` do Compose tự tạo, không thấy tên `manager`, `/health` qua cổng nội bộ trả 503 trong khoảng 85 giây | Lỗi của tôi: tệp `docker-compose.lan.yml` thiếu `networks: larp-net` | Thêm dòng đó và một ca kiểm thử, tạo lại riêng `frontend-lan` (23:25:17, `/health` 200 lúc 23:25:18), gỡ mạng rỗng `larp_default`. Cổng 80 không gián đoạn |

Khe sao chép `larp_standby` đang giữ WAL cho máy AWS: 78 MB ở lần kiểm đầu sau khi mất liên lạc, **839 MB lúc 23:45** (ước khoảng 9 MB mỗi phút).
`max_slot_wal_keep_size` là 4 GB, nên đĩa laptop không đầy. Nếu máy AWS chưa lên lại trước khi chạm 4 GB (ước khoảng
5–6 giờ sáng 26/12 nếu tốc độ giữ nguyên) thì bản sao phải dựng lại bằng `scripts/standby/tao_ban_sao.sh`.

## Hai phát hiện về môi trường lab

1. **Laptop không có giao diện nào thuộc 172.16.212.0/24.** `vmnet1` là host-only và đang đặt `VIRTUAL_ADAPTER no`. Mạng
   duy nhất laptop và máy nạn nhân cùng có là `vmnet8`, nên địa chỉ nội bộ dùng trong đợt này là **192.168.0.1**, cổng 443.
   Đề bài ghi "địa chỉ của laptop trên mạng lab"; script vẫn tự tìm 172.16.212.x trước. Sửa tận gốc cần root:
   `sudo vmware-netcfg`, bật card ảo của máy chủ cho vmnet1, rồi làm theo mục "Đổi địa chỉ" của AGENT_LAN.md.
2. **Docker tạo một container trên mạng bridge thì lưu lượng `vmnet8` của máy ảo đứt khoảng 4 giây.** Đo bằng `ping` từ
   máy nạn nhân tới 192.168.0.1 và 1.1.1.1: mỗi lần tạo container mất khoảng 4 giây gói tin. Container dùng mạng của máy,
   không mạng, và `docker compose exec` không gây ra. Vài lần liên tiếp làm Agent quá 30 giây không nhận biên nhận
   heartbeat, tự thoát ("WATCHDOG TRIGGERED") và upstart khởi động lại. Đây là nguyên nhân các lần Agent "tự nối lại không
   rõ lý do" ở các đợt trước (ví dụ 21:29:45). Các lần đo dưới đây chạy script với `PEER_DOCKER_NET=host` để tránh.

## Pytest

Mốc trong [TRANG_MAY_CHU.md](TRANG_MAY_CHU.md): 122 tệp, 1515 đạt, 10 hỏng, 22 bỏ qua, 2 lỗi nạp, 1 quá giờ.

| Lần chạy | Tệp | Đạt | Hỏng | Lỗi nạp | Bỏ qua | Quá giờ |
|---|---|---|---|---|---|---|
| Tính năng tắt | 125 | 1550 | 10 | 2 | 22 | 1 |
| Tính năng bật (`LARP_PROTECTED_CIDRS`, `LARP_PROTECTED_HOSTS`, `LAN_TLS_ADDR`, `LAN_TLS_PORT`) | 125 | 1550 | 10 | 2 | 22 | 1 |

Các ca hỏng, lỗi nạp và quá giờ trùng đúng mốc (`test_ai_no_time_limit` 1, `test_auth_evidence_pipeline` 2,
`test_process_tree_improved` 1, `test_qa_benchmark` 1, `test_reasoning_orchestrator` 4, `test_reconnect_watchdog` 1; lỗi nạp
`test_network_attribution_and_beaconing`, `test_web_attack_rule`; quá giờ `test_risk_analyst_qa_v2`). Thêm 35 ca mới, đều đạt.
Phía Agent: 36 ca mới đạt (`agent/test_manager_path.py`, `agent/test_manager_protection.py`).

Sau khi tách container riêng (commit `6f639e7`) chỉ chạy lại 10 tệp đọc cấu hình Nginx, Compose và script: 93 ca, đều đạt
(`test_lan_tls_config.py` 13 ca). Cả bộ chưa chạy lại sau commit đó.

`nginx -t` trong container tạm không mạng: `nginx.conf` và `nginx.ha.conf` đạt, chỉ nghe cổng 80; `lan_tls/single.conf` và
`lan_tls/ha.conf` đạt, chỉ nghe 443.

## Bảng kết quả

Có hai thiết kế trong đợt này. **Thiết kế đầu** (commit `7440cf2`): khối TLS nạp thêm vào Nginx chính, bật/tắt phải tạo lại
Nginx. **Thiết kế cuối** (commit `6f639e7`): container riêng `frontend-lan`. Bài 3, 6, 7, 8, 10 được đo ở cả hai; hệ thống
đang chạy thiết kế cuối.

| Bài | Kết quả | Tóm tắt số đo |
|---|---|---|
| 1. Mã mới, tính năng tắt | Đạt phần Nginx và Agent; **phần Manager chưa** | Pytest trùng mốc; 5/5 và 5/5; không cổng mới. Manager chưa được tạo lại |
| 2. Bật cả hai phía | Agent nối đường nội bộ: đạt; **hiển thị đường: chưa** | Khởi động tới lúc nối: 0,15 / 0,15 / 0,16 / 0,14 / 0,16 / 0,14 giây |
| 3. Chặn rồi gỡ 20 địa chỉ, đường nội bộ, chia tải | Đạt (2 lượt) | 20/20 và 20/20 mỗi lượt, mỗi địa chỉ đúng một lệnh; cả hai Manager trả lời web |
| 4. Giết Manager đang giữ Agent | **Chưa chạy** | Manager bị giết sẽ bị cổng gác giữ khi không hỏi được máy AWS |
| 5. Chặn địa chỉ của chính máy chủ | Phía Agent: đạt ở cả hai đường; **phía Manager: chưa** | 3/3 lệnh bị Agent từ chối, 2 lượt; 0 luật DROP |
| 6. Tắt cổng nội bộ | Đạt (4 lượt) | Agent sang Cloudflare 5,5–13,2 giây sau khi mất đường nội bộ; lệnh chặn tới nơi đúng một lần |
| 7. Bật lại cổng nội bộ | Đạt (4 lượt) | Agent tự về sau 130,2 / 131,0 / 62,2 / 75,4 giây |
| 8. Chứng chỉ không do chứng chỉ gốc ký | Đạt (2 lượt) | Agent từ chối sau 0,15–0,16 giây, log ghi đúng lý do, vẫn nối Cloudflare |
| 9. Cô lập rồi gỡ cô lập | **Chưa chạy** | Máy nạn nhân không có systemd (không có bộ hẹn giờ hoàn tác) và không có `nft` (cô lập chỉ chạy bằng nft) |
| 10. Tắt cả hai phía | Đạt (2 lượt) | Agent nối Cloudflare 0,53–0,54 giây; 5/5 và 5/5 mỗi lượt |
| Bước 7 của trình tự: bật lại, 2 địa chỉ | Đạt | 2/2 và 2/2; Agent trên đường nội bộ |

## Từng lần đo

### Bài 1 — mã mới, tính năng tắt ở cả hai phía

| Giờ | Việc | Kết quả |
|---|---|---|
| 22:3x | Nạp lại cấu hình cổng 80 mới vào Nginx | Chỉ công bố `0.0.0.0:80`; `curl` tới 443 bị từ chối (mã thoát 7) |
| 22:41:32 | Cài mã Agent mới lên máy nạn nhân, không có biến LAN | Nối lại qua Cloudflare sau khoảng 2 giây; 8 tệp khác bản sao lưu đúng như dự kiến, thêm `manager_path.py` |
| 22:42 | Chặn 203.0.113.131–135 | 5/5, 5,2–5,9 giây |
| 22:42 | Gỡ 203.0.113.131–135 | 5/5, 5,4–5,8 giây; web do `manager` 98 lần, `manager2` 97 lần trả lời |
| — | Manager chạy mã mới | **Chưa**: không tạo lại Manager khi không hỏi được máy AWS |

### Bài 2 — bật ở cả hai phía

| Giờ | Việc | Kết quả |
|---|---|---|
| 22:43:14 | `lan_tls.sh bat --dia-chi 192.168.0.1 --co` (thiết kế đầu) | `/health` qua cổng nội bộ, có kiểm chứng chỉ: 200. Cổng công bố `192.168.0.1:443` |
| 22:4x | Agent khởi động lại với hai biến LAN | Log: `[PATH] đổi đường: chưa nối → nội bộ (LAN)`; nối sau 0,15 giây |
| 22:5x | Khởi động lại Agent 3 lần | 0,15 / 0,16 / 0,14 giây; lần lượt vào `manager2`, `manager`, `manager2` |
| 23:25:35 | Như trên, thiết kế cuối | 0,16 giây |
| 23:45:09 | Như trên, lần bật cuối | 0,14 giây |
| — | API `/api/v1/system/topology` và `trang-thai` ghi đúng đường | **Chưa**: hiện "chưa ghi đường" vì Manager chạy mã cũ. Bằng chứng đường đi lấy từ log Agent và log truy cập của Nginx (`/ws/agent` từ 192.168.0.135) |

Đăng nhập web qua `https://192.168.0.1` (bằng `curl` có `--cacert`): đăng nhập 200, cookie `HttpOnly; SameSite=lax; Secure`;
API có token 200, không token 401; làm mới phiên bằng cookie 200; Origin lạ 403; `wss://192.168.0.1/ws/dashboard` mở được
và nhận tin đầu. Không phải sửa mã nào cho cookie, CORS hay tên miền cho phép. Chưa thử bằng trình duyệt thật.

### Bài 3 — chặn rồi gỡ 20 địa chỉ khi Agent đi đường nội bộ, chế độ chia tải

| Lượt | Địa chỉ | Chặn | Gỡ | Lệnh trong bảng `commands` | Web do Manager nào trả lời |
|---|---|---|---|---|---|
| Thiết kế đầu, 22:5x | 203.0.113.140–159 | 20/20, 4,3–5,9 s (trung bình 5,2) | 20/20, 4,9–5,5 s (trung bình 5,2) | 20 `block_ip` + 20 `unblock_ip`, 20 địa chỉ khác nhau mỗi loại, đều SUCCESS | `manager` 368, `manager2` 368 |
| Thiết kế cuối, 23:25:51–23:29:22 | 203.0.113.200–219 | 20/20 (thời gian từng lần không giữ lại) | 20/20; 11 lần cuối 5,1–5,2 s | 20 + 20, 20 địa chỉ khác nhau mỗi loại, đều SUCCESS | `manager` 361, `manager2` 368 |

### Bài 5 — thử chặn địa chỉ nội bộ của máy chủ và địa chỉ công khai

Danh sách Agent bảo vệ, đọc trên máy nạn nhân ở cả hai trạng thái đường: `192.168.0.1` (Manager, đường nội bộ),
`104.21.77.59`, `172.67.204.217` và 2 địa chỉ IPv6 (Manager, kênh quản trị).

| Giờ | Agent đang đi | Lệnh chặn | Kết quả |
|---|---|---|---|
| 22:59:29 | đường nội bộ | 192.168.0.1 | Agent từ chối: `PROTECTED_TARGET … Manager (đường nội bộ)` |
| 22:59:29 | đường nội bộ | 104.21.77.59 | Agent từ chối: `PROTECTED_TARGET … Manager (kênh quản trị)` |
| 22:59:29 | đường nội bộ | 172.67.204.217 | Agent từ chối, như trên |
| 23:07:09 | đường công khai | 192.168.0.1 | Agent từ chối |
| 23:07:09 | đường công khai | 104.21.77.59 | Agent từ chối |
| 23:07:09 | đường công khai | 172.67.204.217 | Agent từ chối |

Không có luật DROP nào cho ba địa chỉ này. **Phía Manager chưa đạt trên hệ thống thật:** Manager đang chạy mã cũ nên vẫn
chuyển lệnh xuống Agent. Phần từ chối ở Manager mới có test đơn vị (`test_manager_protected_paths.py`, 4 ca đạt).

### Bài 6 — tắt cổng nội bộ trên máy chủ, giữ Internet

| Lượt | Agent mất đường nội bộ | Lý do Agent ghi | Nối Cloudflare | Lệnh chặn gửi trong lúc chuyển |
|---|---|---|---|---|
| Thiết kế đầu, 23:06:14 | +10,77 s sau khi tắt | quá 3 giây chưa xong bắt tay TLS và nâng cấp WebSocket | +23,95 s (13,2 s sau khi mất) | 203.0.113.161, gửi lúc tắt: VERIFIED sau 4,6 s, đúng 1 lệnh, 1 luật vào + 1 luật ra |
| Thiết kế đầu, 23:14:49 | +10,46 s | như trên | +20,90 s (10,4 s sau khi mất) | 203.0.113.162, gửi đúng lúc Manager thấy Agent vừa ngắt: Manager **không gửi** ("Agent đang offline…"), yêu cầu nằm chờ, 0 lệnh. Duyệt lại sau khi Agent nối: VERIFIED sau 5,0 s, đúng 1 lệnh |
| Thiết kế cuối, 23:29:53 | 23:30:27,24 | như trên | 23:30:32,72 (5,5 s sau khi mất) | 203.0.113.163, gửi 1 giây sau khi gọi lệnh tắt (cổng chưa đóng): VERIFIED sau 3,9 s, đúng 1 lệnh |
| Thiết kế cuối, 23:33:26 | 23:33:36,19 (10,1 s sau khi cổng ngừng trả lời) | cổng nội bộ từ chối kết nối | 23:33:42,78 (6,6 s sau khi mất) | 203.0.113.164, gửi đúng lúc cổng ngừng trả lời (23:33:26,27): VERIFIED sau 4,6 s, đúng 1 lệnh, 1 luật vào + 1 luật ra |

Một lần thử lúc 23:00 bị loại: Agent tự khởi động lại vì hiện tượng đứt `vmnet8` nói ở trên (nối lại sau 17,6 giây).
Ở thiết kế đầu, lần gửi lệnh đầu tiên qua cổng 80 đúng lúc Nginx đang được tạo lại trả "HTTP 0"; các lượt sau gửi thẳng
vào `manager` (cổng 8005). Thiết kế cuối không còn trường hợp đó vì Nginx chính không bị tạo lại.

### Bài 7 — bật lại cổng nội bộ

| Lượt | Cổng mở lại | Agent về đường nội bộ | Số giây |
|---|---|---|---|
| Thiết kế đầu | 23:03:17 | 23:05:27 | 130,2 |
| Thiết kế đầu | 23:08:30,6 | 23:10:41 | 131,0 |
| Thiết kế cuối | 23:31:31,71 | 23:32:33,91 | 62,2 |
| Thiết kế cuối | 23:34:27,78 | 23:35:43,20 | 75,4 |

Log mỗi lần: `[PATH] đổi đường: công khai (Cloudflare) → nội bộ (LAN) (lý do: đường nội bộ trả lời 2 lần thử liên tiếp)`.
Ở thiết kế đầu, Nginx bị tạo lại làm Agent rớt kết nối và bộ đếm 60 giây chạy lại từ đầu, nên lâu hơn.

### Bài 8 — chứng chỉ máy chủ không do chứng chỉ gốc ký

| Lượt | Đổi sang chứng chỉ giả | Laptop hỏi có kiểm chứng chỉ | Agent khởi động lại | 75 giây sau | Trả chứng chỉ thật | Agent về đường nội bộ |
|---|---|---|---|---|---|---|
| Thiết kế đầu | 23:10:58 | `curl` mã thoát 60 | +0,16 s: "không dùng đường nội bộ: chứng chỉ máy chủ không qua kiểm tra: self-signed certificate"; nối Cloudflare +0,70 s | 0 lần chuyển về, heartbeat còn tươi | 23:12:43 | sau 78,3 s |
| Thiết kế cuối | 23:36:00 | `curl` mã thoát 60 | +0,15 s: cùng lý do; nối Cloudflare +0,55 s | 0 lần chuyển về, heartbeat 4 giây trước | 23:37:26 | sau 97,2 s |

Sau mỗi lượt, chứng chỉ thật được trả lại và kiểm bằng `openssl verify` (OK), khóa giữ quyền 600.

### Bài 9 — cô lập máy nạn nhân

**Chưa chạy.** Hai điều kiện đề bài đặt ra trước bài này không xác nhận được trên máy nạn nhân (Ubuntu 14.04, upstart):
không có systemd nên không có bộ hẹn giờ tự hoàn tác tường lửa, và không có `nft` trong khi cô lập có phạm vi chỉ chạy
bằng nft. Việc Agent bảo vệ cả hai đường khi cô lập mới có test đơn vị (`agent/test_manager_protection.py`).

### Bài 10 — tắt tính năng ở cả hai phía

| Lượt | Máy chủ sau khi tắt | Agent | Chặn | Gỡ |
|---|---|---|---|---|
| Thiết kế đầu, 23:1x | chỉ cổng 80; `curl` tới 443 mã thoát 7 | nối Cloudflare +0,53 s | 203.0.113.181–185: 5/5, 3,5–6,1 s | 5/5, 5,2–5,6 s (`manager` 93, `manager2` 93) |
| Thiết kế cuối, 23:42:28 | không còn container `frontend-lan`; `.env` không còn khai báo; không tiến trình nào nghe 443 | nối Cloudflare +0,54 s, không có dòng `[PATH]` (chạy như bản cũ) | 203.0.113.186–190: 5/5, 4,4–5,5 s | 5/5, 5,2–5,5 s (`manager` 89, `manager2` 101) |

### Bước 7 của trình tự — bật lại ở cả hai phía

| Giờ | Việc | Kết quả |
|---|---|---|
| 23:39:23 | Chặn rồi gỡ 203.0.113.191–192, Agent trên đường nội bộ | 2/2 (1,1 và 5,1 s) và 2/2 (5,1 và 5,2 s) |
| 23:44:21 | `lan_tls.sh bat --co` sau bài 10 | `/health` qua cổng nội bộ 200 |
| 23:45:09 | Agent bật lại đường nội bộ | nối đường nội bộ sau 0,14 giây |
| 23:45 | Chặn rồi gỡ 203.0.113.193–194 | 2/2 (3,5 và 5,2 s) và 2/2 (5,2 và 5,2 s); `manager` 36, `manager2` 34 |

Sau đợt đo, máy nạn nhân không còn luật DROP nào. Địa chỉ thử đã dùng: 131–135, 140–159, 161–164, 181–194, 200–219.
Mỗi lần chặn bằng iptables để lại một luật ghi chú `larp-verify:…` không có hành động trong chuỗi `LARP_BLOCK_IN` (63 luật);
đó là hành vi có sẵn của phần thực thi chặn, không sửa.

## Gián đoạn mỗi lần khởi động lại

| Giờ | Việc | Web cổng 80 | Agent |
|---|---|---|---|
| 22:43:14 | Bật, thiết kế đầu (tạo lại Nginx chính) | ngừng khoảng 5 giây (22:43:38–42) | tự khởi động lại hai lần vì hiện tượng đứt `vmnet8` |
| 23:00–23:15 | Tắt và bật, thiết kế đầu, 4 lần tạo lại Nginx chính | ngừng 9–11 giây mỗi lần | như bài 6 và 7 |
| 23:23:12 | Nạp lại cấu hình Nginx chính tại chỗ | không gián đoạn | không rớt |
| 23:23:28–23:25:26 | Bật, thiết kế cuối (kể cả lần lỗi mạng) | 0/122 lần hỏi khác 200 | không rớt (đang đi Cloudflare) |
| 23:29:50–23:39:40 | 2 lượt tắt, 2 lượt bật, đổi chứng chỉ | 0/587 lần hỏi khác 200; trang công khai 0 lần lỗi | như bài 6, 7, 8 |
| 23:42:26–23:45:35 | 1 lượt tắt, 1 lượt bật | 0/188 lần hỏi khác 200; trang công khai 0 lần lỗi | như bài 10 |

Không Manager nào bị khởi động lại trong cả đợt.

## Chưa chạy, cần người

- **Mất Internet thật.** Người dùng tự ngắt Internet của laptop rồi chạy
  `LARP_USER=… LARP_PASS=… scripts/lan_tls/thu_mat_internet.sh`: script kiểm Agent còn nối đường nội bộ, chặn rồi gỡ 5 địa
  chỉ và ghi dịch vụ nào ngừng. Script chưa chạy lần nào trong điều kiện mất mạng thật.
- **Chuyển máy sang AWS khi Agent đi đường nội bộ.** Mới có test đơn vị và mô phỏng (cổng mở mà không nâng cấp được
  WebSocket thì Agent rơi về Cloudflare).
- **Khởi động lại laptop khi cổng nội bộ đang bật.** Theo thiết kế, nếu `vmnet8` lên sau Docker thì chỉ `frontend-lan`
  không chạy; đã thử riêng rằng Docker từ chối khởi động container có cổng trên địa chỉ không tồn tại, chưa thử bằng khởi
  động lại máy thật.

## Mã commit

| Commit | Nội dung |
|---|---|
| `95111b2` | Agent chọn đường ở mỗi lần nối: nội bộ trước, không được thì công khai |
| `6d22d45` | Agent bảo vệ cả hai đường về Manager |
| `af0ed2d` | Manager ghi đường từ header `X-LARP-Path`, trả trong API topology |
| `ba84278` | `manager_protected()` từ chối địa chỉ của tên miền công khai |
| `7440cf2` | Cổng TLS nội bộ trên Nginx, `scripts/lan_tls.sh` |
| `277b223` | Script không tạo lại Manager khi cổng gác sẽ giữ nó |
| `6f639e7` | Cổng TLS nội bộ chạy trong container riêng `frontend-lan` |
