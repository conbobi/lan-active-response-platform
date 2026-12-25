# Chia tải: hai Manager trên máy chính

Cập nhật: 25/12/2026. Kết quả đo: [NGHIEM_THU_CHIA_TAI.md](NGHIEM_THU_CHIA_TAI.md).
Máy dự phòng AWS không đổi: xem [MANAGER_DU_PHONG.md](MANAGER_DU_PHONG.md).

**Mặc định TẮT.** Không bật thì hệ thống chạy một Manager, đúng như bản đã nghiệm thu ngày 25/12/2026.

## 1. Hình dạng

```
Internet → Cloudflare Tunnel → Nginx (frontend) ─┬─ manager   ┐
                                                 └─ manager2  ├─ cùng một PostgreSQL bản chính (db)
                              worker (việc nền, Telegram) ────┘
```

| Container | Việc | Cờ |
|---|---|---|
| `manager`, `manager2` | Nhận web và Agent. Không chạy việc nền. | `LARP_BACKGROUND=off` |
| `worker` | Việc nền (quét Agent chết, đồng bộ CVE, hết hạn chặn…), bot Telegram. Không nhận Agent, không có API, chỉ có `/health`. | `LARP_BACKGROUND=only` |
| `migrate` | Tạo bảng và dữ liệu gốc một lần rồi thoát. Ba container trên chỉ khởi động sau khi nó xong. | `LARP_SCHEMA_INIT=on` |
| `frontend` | Nginx chia xoay vòng `/api/`, `/ws/`, `/health` cho hai Manager (`frontend/nginx.ha.conf`). | — |

Máy AWS vẫn là **một** Manager cài sẵn và tắt, không tham gia chia tải.

## 2. Bật, tắt, xem trạng thái

Mọi lệnh chạy trên máy chính, trong thư mục repo.

| Việc | Lệnh | Gián đoạn |
|---|---|---|
| Xem đang ở chế độ nào | `scripts/chia_tai.sh trang-thai` | không |
| Bật hai Manager | `scripts/chia_tai.sh bat` (hỏi gõ CO) | khoảng nửa phút, Agent tự nối lại |
| Về lại một Manager | `scripts/chia_tai.sh tat` (hỏi gõ CO) | khoảng nửa phút, Agent tự nối lại |

Chế độ được khai báo ở **đúng một chỗ**: dòng `COMPOSE_FILE=docker-compose.yml:docker-compose.ha.yml` trong `.env` của
máy chính. `bat` ghi dòng đó, `tat` xóa nó. Docker Compose tự đọc dòng này, nên khi đang chia tải thì
`docker compose ps`, `docker compose logs`, `docker compose down` rồi `up -d` và các script chuyển máy đều tự dùng đủ bộ
dịch vụ. Không sửa dòng này bằng tay, và không đặt nó trên máy AWS.

`bat` từ chối chạy khi: PostgreSQL máy chính không phải bản chính, máy AWS đang là máy chính, thiếu `JWT_SECRET_KEY`
hoặc `OPERATOR_SESSION_KEY`, hoặc `nginx -t` báo lỗi. `tat` không xóa volume nào; nó chỉ gỡ ba container `manager2`,
`worker`, `migrate` rồi tạo lại `manager` và `frontend` theo `docker-compose.yml`.

## 3. Manager nào đang giữ Agent nào

Trên web: menu **Hệ thống → Máy chủ và dự phòng** hiện cùng thông tin này và tự làm mới 5 giây một lần
([TRANG_MAY_CHU.md](TRANG_MAY_CHU.md)). Trên máy:

`scripts/chia_tai.sh trang-thai` in:

- trạng thái từng container;
- Nginx chia 20 lần gọi `/health` cho Manager nào (đọc header `X-Manager`);
- bảng `agent_presence`: mỗi Agent đang nối vào Manager nào, nối lúc mấy giờ, heartbeat còn tươi (trong 15 giây) hay đã cũ;
- việc nền đang do worker nào giữ khóa.

Trên trình duyệt: mở công cụ nhà phát triển, tab Network, mỗi câu trả lời `/api/…` có header `X-Manager: manager` hoặc
`manager2`.

## 4. Khi một Manager chết

Không phải làm gì ngay: hệ thống tự chạy tiếp bằng Manager còn lại.

1. Nginx không nối được Manager chết thì trong 5 giây tới gửi hết sang Manager kia. Yêu cầu đang dở trên Manager chết
   bị lỗi một lần; POST/PATCH đã tới Manager thì Nginx **không** tự gửi lại (một lệnh chặn không bị gửi hai lần).
2. Agent đang nối vào Manager chết sẽ mất kết nối và tự nối lại qua Nginx vào Manager còn lại.
3. Trong tối đa 15 giây sau khi Manager chết, web có thể vẫn coi Agent đó là "đang nối". Lệnh tạo trong lúc này nằm ở
   trạng thái chờ và được Manager mới giao khi Agent nối lại.
4. Lệnh chặn đã giao cho Agent nhưng chưa có biên nhận khi Manager chết: sau 90 giây trang "Chặn IP" ghi
   "Chưa nhận phản hồi" (TIMEOUT). Lệnh chặn không tự gửi lại (`max_retries=0`, có chủ ý). Bấm "Kiểm tra lại" để hỏi
   tường lửa của Agent.

Bật lại Manager đã chết: `docker compose up -d manager` (hoặc `manager2`). Xem lý do: `docker compose logs --tail 80 manager`.

Worker chết thì web và Agent vẫn chạy, chặn IP từ web vẫn được; nhưng không có cảnh báo Telegram, không bấm được nút
trên Telegram và việc nền dừng cho tới khi `docker compose up -d worker`.

## 5. Chuyển máy khi đang chia tải

Không đổi cách làm: `scripts/chuyen_sang_aws.sh` trên máy AWS, `scripts/tra_ve_may_chinh.sh` trên máy chính.

- Chuyển có chủ đích khi máy chính còn bật: tắt trước `docker compose stop cloudflared frontend worker manager2 manager`.
- Trả về: script tự bật đủ `manager`, `manager2`, `worker` và báo khi cả ba healthy.
- Cổng gác vai trò chạy trong cả ba container. Khi bị giữ, cả ba cùng đứng chờ và chỉ **một** tin Telegram được gửi.
- `migrate` không chạy trên PostgreSQL đang là bản sao, và không chạy khi cổng gác không cho máy này làm máy chính.
- `scripts/standby/day_sang_aws.sh` không chép dòng khai báo chia tải sang máy AWS.

## 6. Cơ chế

**Ai đang nối (cờ `LARP_SHARED_PRESENCE`).** Bảng `agent_presence` ghi mỗi Agent đang nối vào Manager nào
(`manager_id`) với số thứ tự kết nối tăng dần (`conn_epoch`). Chỉ ghi khi kết nối **đã xác thực bằng token** được
thiết lập và khi nó đóng, không ghi theo heartbeat. Độ tươi lấy từ `agents.last_seen`, vốn được cập nhật mỗi
heartbeat (Agent gửi 5 giây một lần). Một Agent được coi là đang nối khi nó nằm trong RAM của Manager này, hoặc có
dòng trong bảng, heartbeat trong 15 giây và vẫn có tên trong `NETWORK_AGENT_TOKENS`. Mỗi tiến trình giữ một bản sao
trong RAM, làm mới mỗi giây; đọc cơ sở dữ liệu lỗi thì xóa bản sao và coi như không biết Agent nào đang nối.

**Một Agent, một chủ.** Trước khi giao lệnh ở mỗi heartbeat, Manager kiểm tra dòng `agent_presence` còn đúng
`manager_id` và `conn_epoch` của kết nối đó. Không đúng nghĩa là Agent đã nối sang Manager khác: kết nối cũ bị đóng
(mã 1012) và không nhận lệnh nào. Khi kết nối đóng, dòng chỉ bị xóa nếu vẫn là của chính kết nối đó.

**Một lệnh, một lần giao.** Lệnh chờ được nhận bằng `UPDATE commands SET status='SENT' WHERE id=… AND status='PENDING'`;
Manager nào cập nhật được dòng thì mới giao. Phần thực thi lệnh không đổi.

**Một worker.** Việc nền chạy sau một khóa trong PostgreSQL (`pg_try_advisory_lock(823001, 1)`). Lỡ bật hai worker thì
cái thứ hai ghi log rồi đứng chờ; cái đầu tắt thì cái thứ hai nhận khóa.

**Tin thời gian thực giữa hai Manager (cờ `LARP_CLUSTER_EVENTS`, mặc định tắt).** `/ws/dashboard` và các luồng tiến
trình (phân tích AI, soạn luật) chỉ tới trình duyệt nối đúng Manager phát tin. Bật cờ thì Manager báo cho Manager kia
qua `LISTEN/NOTIFY` của PostgreSQL. Kênh chỉ chở mã: loại tin, mã Agent, mã lượt chạy, mã job, tên bộ đệm; không chở
nội dung sự cố, địa chỉ IP hay câu trả lời của mô hình. Manager nhận tin tự đọc phần còn lại từ cơ sở dữ liệu.

## 7. Các chỗ từng chỉ đọc RAM để biết Agent có đang nối

Tất cả giờ đi qua `app/services/core/presence.py`. Tắt cờ thì chỉ đọc RAM như trước.

| Chỗ | Dùng để |
|---|---|
| `services/response/access_control.py` — `online()` | chặn và gỡ chặn IP (web và Telegram) |
| `services/response/containment.py` — `online()`, `capable()`, khả năng `block_ip`/cô lập, `capabilities_reported_at` | diệt tiến trình, cách ly tệp, cô lập máy, thu bằng chứng |
| `routers/v1/network_router.py` — `_network_online()` | kênh lệnh mạng |
| `routers/v1/response_assist_router.py` — hai chỗ | trợ lý ứng phó |
| `services/vuln_intel/assessment.py` — `is_online()`, `capabilities()`, `PLATFORMS` | quét lỗ hổng theo máy |

Không đổi: `websocket/agent_ws.py` (chính nơi giữ kết nối), `websocket/connection_manager.py` (gửi qua socket đang
giữ), `websocket/dashboard_connection_manager.py` (danh sách trình duyệt, không phải Agent).

## 8. Trạng thái phát hiện theo Agent

Telemetry của một Agent luôn do đúng Manager đang giữ kết nối của nó xử lý, vì tin đi trên chính kết nối đó. Điểm làm
mượt (EMA) đọc từ cơ sở dữ liệu nên không phụ thuộc Manager nào.

- **Máy trạng thái SYN flood** (`consecutive_attacks`): được xóa khi Agent ngắt kết nối, nên bắt đầu lại từ đầu trên
  Manager mới.
- **Bộ đếm chống rung của luật bất thường** (`_rule_hit_counter`): **không** được xóa khi Agent ngắt
  (`cleanup_agent()` có trong mã nhưng không nơi nào gọi). Có sẵn từ trước, ở chế độ một Manager cũng vậy. Khi chia
  tải, Agent quay lại Manager từng giữ nó sẽ gặp số đếm cũ của Manager đó; luật không khớp ở chu kỳ đầu thì về 0.
  Phần này không được sửa trong đợt chia tải.

## 9. Giới hạn

1. **Hai Manager nằm cùng một máy.** Chia tải chịu được một tiến trình Manager chết, không chịu được hỏng cả máy.
   Hỏng máy vẫn phải chuyển sang AWS bằng tay.
2. **PostgreSQL bản chính vẫn là một điểm lỗi.** Nó hỏng thì cả hai Manager cùng dừng, cho tới khi người ra lệnh
   chuyển máy.
3. **Agent chưa có độ trễ ngẫu nhiên khi nối lại**, và **telemetry chưa có số thứ tự chống ghi trùng**. Nhiều Agent
   mất kết nối cùng lúc sẽ nối lại cùng lúc; một tin gửi lại sau khi rớt mạng có thể được ghi hai lần.
4. **Việc đang chạy trong RAM của Manager bị chết thì mất.** Lượt phân tích AI, hỏi–đáp, job soạn luật đang chạy trên
   Manager đó nằm lại ở trạng thái "đang chạy"; phải chạy lại bằng tay.
5. **Mỗi tiến trình có hàng đợi mô hình riêng.** Tối đa ba lời gọi Ollama có thể chờ cùng lúc trên một CPU.
6. **Bộ đệm luật, danh sách cho phép, độ quan trọng tài sản** làm mới sau 30–60 giây trên Manager không nhận thao tác
   sửa, trừ khi bật `LARP_CLUSTER_EVENTS`.
7. **Dòng lệnh thô trong "Hàng đợi lệnh" có thể nằm ở trạng thái "đã gửi"** nếu Manager chết trước khi Agent trả lời.
   Có sẵn từ trước. Trạng thái chặn, gỡ chặn và các hành động ứng phó thì chuyển sang TIMEOUT sau 90 giây.
