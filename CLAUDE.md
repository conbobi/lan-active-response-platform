# LARP EDR — ghi chú cho người (và trợ lý) làm việc trong repo này

LARP = LAN Active Response Platform: EDR dạng Agent–Manager cho mạng LAN nhỏ không có SOC. Đồ án tốt nghiệp;
chỉ có một vai người dùng là quản trị viên, thường không rành kỹ thuật. Ưu tiên: đúng, giải thích được, demo được.
Cập nhật lần cuối: 26/12/2026. Mục lục tài liệu: [docs/README.md](docs/README.md).

## Kiến trúc

| Thành phần | Ở đâu | Ghi chú |
|---|---|---|
| Agent (Python) | `agent/` | Chạy trên máy được bảo vệ, chỉ nối ra Manager qua `wss://…/ws/agent` (đi qua tunnel) |
| Manager (FastAPI) | `manager/app/` | Nhận telemetry, chấm điểm, tạo sự cố, ra lệnh ứng phó, chạy các việc nền và bot Telegram |
| Dashboard (React 19 + Vite, Nginx) | `frontend/` | Image build sẵn; sửa JSX phải build lại image `frontend` |
| PostgreSQL 16 | service `db` | Chỉ công bố ở `127.0.0.1:5432`; `larpdb` là dữ liệu thật, không bao giờ xóa |
| Ollama (CPU) | service `ollama` | Mô hình cục bộ; không có trên máy dự phòng |
| cloudflared | service `cloudflared` | Tunnel `edr.alwayready.id.vn`; chỉ mở khi Manager của máy đó đạt `/health` |
| Máy dự phòng AWS | `docker-compose.standby.yml` | PostgreSQL bản sao chỉ đọc; Manager/Nginx/tunnel cài sẵn nhưng tắt |

Cổng: Manager `8005` (trong container là `8000`), Nginx `80`. `/health` qua Nginx trả `{"status":"ok"}` hoặc 503.

## Ba vai AI và ranh giới dữ liệu

| Vai | Việc | Mô hình | Dữ liệu được gửi đi đâu |
|---|---|---|---|
| Agent A — trợ lý CVE, soạn luật nháp | `services/cve_agent/` | Đám mây (`AI_CHAT_MODEL`, hiện là Gemini) | Chỉ câu hỏi và dữ liệu CVE công khai |
| Agent B — kiểm định luật | `services/ai/rule_*`, `validation_service.py` | Không gọi mô hình, chỉ là mã | Không rời máy |
| Agent C — phân tích và hỏi–đáp sự cố | `services/ai/risk_analyst.py`, `qa_*` | Cục bộ (Ollama); phần lớn câu trả lời do mã tính từ bằng chứng | **Không rời máy** (`AI_ANALYST_FORCE_LOCAL` mặc định là cục bộ) |

Triage sự cố và các trợ lý luật/lỗ hổng dùng `AI_MODEL` (mặc định `sec-q5:latest`, Foundation-Sec-8B). Giao diện không
hiển thị tên mô hình. Mô hình chỉ diễn giải: điểm rủi ro, bằng chứng và quyền hành động do mã quyết định; mô hình
không tự bật luật, không tự chặn.

## Quy tắc bắt buộc

1. **Không đọc to bí mật.** Không in, log hay commit `.env`, token, mật khẩu. Cần biết biến nào tồn tại thì xem
   `.env.example`; script đọc từng khóa bằng `env_get` trong `scripts/standby/lib.sh`.
2. **Không bao giờ `docker compose down -v`**, không truncate `larpdb`. Khởi động lại là `docker compose down` rồi
   `docker compose up -d`. Sao lưu `pg_dump` trước khi đổi cấu hình PostgreSQL (`~/larp-backups/`).
3. **Không sửa phần thực thi chặn IP** (`block_ip`, nftables/iptables) khi người dùng không yêu cầu. Chỉ gọi
   `request_block` / `approve_block` / `reassert_block` có sẵn. "Đã chặn" chỉ được nói theo biên nhận của Agent sau khi
   nó đọc lại tường lửa, không theo bản ghi cũ (docs/van-hanh/CHAN_IP.md).
4. **Dữ liệu sự cố không lên mô hình đám mây**, trên web lẫn Telegram, trên cả hai máy.
5. **Tính năng mới đặt sau cờ, mặc định tắt**; bảng mới thì có migration, không phá bảng cũ.
6. **Số đo phải là số thật.** Lần nào hỏng thì ghi là hỏng; chưa chạy thì ghi là chưa chạy.
7. **Tấn công thử chỉ trong lab 172.16.212.0/24**, do người dùng tự bắn. Địa chỉ thử chặn: 203.0.113.0/24.
8. **Tạo, xóa máy và đổi Security Group trên AWS là việc của người dùng.**

## Cách làm việc

- Làm trên `main`, mỗi phần một commit, gắn tag trước khi sửa lớn, kiểm thử đạt mới push. Một phiên khác có thể
  chạy `git add -A` trên `main`: chỉ `git add` đúng tệp của mình.
- Kiểm thử backend: `cd manager && .venv/bin/python -m pytest app/test/<tệp>` (SQLite tạm, không đụng `larpdb`).
  Chạy cả bộ một lượt hay bị treo; chạy theo tệp. Một số ca hỏng có sẵn ở `test_reasoning_orchestrator.py`,
  `test_ai_no_time_limit.py`, `test_risk_analyst_qa_v2.py` — không được làm số hỏng tăng.
- Frontend: `docker compose build frontend` rồi `up -d` (vite cần node 20; Playwright cần node 22).
- `./manager` được mount vào container: sửa Python chỉ cần tạo lại container `manager`, không cần build.
- Máy chính không có `sudo` không mật khẩu: việc cần root thì đưa lệnh cho người dùng.

## Manager dự phòng (tóm tắt — chi tiết ở docs/van-hanh/MANAGER_DU_PHONG.md)

- Máy chính (LAN, Tailscale `100.113.42.95`) là nơi ghi duy nhất. Máy AWS (`100.106.33.52`) giữ bản sao
  streaming không đồng bộ. Hai máy chỉ nói chuyện qua Tailscale; `db-gate` chỉ nhận đúng địa chỉ máy bên kia.
- Không có gì tự động chuyển máy. Người chạy `scripts/chuyen_sang_aws.sh` trên máy AWS; trả về bằng
  `scripts/tra_ve_may_chinh.sh` trên máy chính.
- Cổng gác vai trò (`manager/app/role_guard.py`, `ROLE_GUARD_ENABLED`): máy chính hỏi máy AWS trước khi chạy
  Manager; AWS đang là chính hoặc không hỏi được thì không tự chạy và báo Telegram.
- `ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=on` (mặc định tắt, CHỈ máy chính/`ask-peer`): không hỏi được máy AWS thì máy
  chính hỏi lại 15 giây rồi tự chạy (`alone_by_policy`, báo Telegram một lần); thấy AWS là bản chính thì vẫn giữ/dừng.
  Không bao giờ đặt trên máy AWS. Sau khi chuyển sang AWS phải bỏ cờ này ở máy chính cho tới khi trả về.
- Sau khi đổi mã ở máy chính: `scripts/standby/day_sang_aws.sh` để máy dự phòng cùng phiên bản.

## Chia tải hai Manager (tóm tắt — chi tiết ở docs/van-hanh/CHIA_TAI.md)

- Mặc định TẮT. Chỉ có trên máy chính: `manager` + `manager2` sau Nginx, `worker` chạy việc nền và Telegram,
  `migrate` tạo bảng một lần. Máy AWS luôn là một Manager cài sẵn và tắt.
- Chế độ khai báo ở đúng một chỗ: dòng `COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml` trong `.env` máy chính.
  Bật/tắt/xem bằng `scripts/chia_tai.sh bat|tat|trang-thai`; không sửa dòng đó bằng tay.
- Cờ do `docker-compose.ha.yml` đặt: `LARP_SHARED_PRESENCE` (bảng `agent_presence`), `LARP_BACKGROUND=on|off|only`,
  `LARP_SCHEMA_INIT`, `LARP_CLUSTER_EVENTS` (LISTEN/NOTIFY, chỉ chở mã sự kiện). Tắt hết thì mã chạy như bản một Manager.
- Hỏi "Agent có đang nối không" phải qua `app/services/core/presence.py`, không đọc thẳng RAM của `connection_manager`.

## Agent trong LAN (tóm tắt — chi tiết ở docs/van-hanh/AGENT_LAN.md)

- Mặc định TẮT. Bật thì có thêm container `frontend-lan` (Nginx chỉ TLS, `docker-compose.lan.yml`) trên đúng một địa chỉ
  nội bộ; Nginx chính và tunnel không bị đụng tới. Bật/tắt/xem: `scripts/lan_tls.sh bat|tat|trang-thai`.
- Agent có `LAN_MANAGER_URL` + `LARP_LAN_CA_FILE` thì thử đường nội bộ trước ở mỗi lần nối (hạn 3 giây, luôn kiểm chứng
  chỉ), không được thì đi Cloudflare, 60 giây thử lại. Không thêm tùy chọn nào tắt kiểm tra chứng chỉ.
- Khóa riêng ở `.larp_lan_tls/` (ngoài git, ngoài image). Lab đang dùng `192.168.0.1` (vmnet8) vì laptop không có giao
  diện 172.16.212.0/24.
- Không hỏi được máy AWS mà cờ `ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE` tắt thì KHÔNG tạo lại/khởi động lại Manager (cổng
  gác sẽ giữ nó): `lan_tls.sh` và `chia_tai.sh` tự dừng. `docker compose up -d` trần luôn theo đúng dòng `COMPOSE_FILE`.
- Lab VMware: Docker tạo container mạng bridge làm `vmnet8` đứt ~4 giây; khi đo Agent, chạy script với `PEER_DOCKER_NET=host`.

## Bản đồ nhanh

| Cần sửa gì | Xem ở đâu |
|---|---|
| Chấm điểm rủi ro, tạo sự cố, luật | `manager/app/services/risk_assessment_service.py`, `services/detection/`, `services/rule_engine.py` |
| Hỏi–đáp sự cố (cây ý định, cache, mô hình) | `manager/app/services/ai/qa_*.py`, `risk_analyst.py` |
| Trợ lý CVE | `manager/app/services/cve_agent/`, `services/vuln_intel/` |
| Soạn luật bằng AI | `manager/app/services/ai/harvest_service.py`, `rule_generator.py`; trang `frontend/src/pages/AIHarvestPlayground.jsx` |
| Ứng phó, chặn IP, chính sách | `manager/app/services/response/`; phía Agent: `agent/ip_blocklist.py`, `agent/commands/ip_block.py`; docs/van-hanh/CHAN_IP.md |
| Telegram | `manager/app/services/telegram/` |
| Sao chép, chuyển máy | `scripts/standby/`, `scripts/chuyen_sang_aws.sh`, `scripts/tra_ve_may_chinh.sh` |
| Chia tải hai Manager | `docker-compose.ha.yml`, `frontend/nginx.ha.conf`, `scripts/chia_tai.sh`, `manager/app/services/core/{presence,background_lock,cluster_events}.py`, `manager/app/core/runtime_mode.py`, `manager/app/migrate.py` |
| Trang "Máy chủ và dự phòng" (chỉ đọc), nhật ký chuyển máy | `manager/app/services/core/topology.py`, `routers/v1/system_router.py`, `models/failover_event.py`, `frontend/src/pages/SystemTopology.jsx`, `components/layout/TopologyBadge.jsx`; route thật ở `frontend/src/App.jsx`; docs/van-hanh/TRANG_MAY_CHU.md |
| Agent trong LAN, cổng TLS nội bộ | `agent/manager_path.py`, `docker-compose.lan.yml`, `frontend/lan_tls/`, `scripts/lan_tls.sh`, `scripts/lan_tls/`, `manager/app/services/response/protected_hosts.py`; đường đi của Agent: `websocket/agent_ws.py`, `services/core/presence.py` |
| Bản đồ mã do công cụ sinh | `docs/graphify-out/GRAPH_REPORT.md` (chỉ là chỉ mục; mã nguồn mới là căn cứ) |
