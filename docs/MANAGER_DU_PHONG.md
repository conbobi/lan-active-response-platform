# Manager dự phòng trên AWS

Tài liệu vận hành cho quản trị viên. Mục tiêu: khi máy chính (LAN) hỏng, một người bấm một lệnh là hệ thống chạy
tiếp trên máy AWS; khi máy chính sống lại thì nó **không tự chạy** và không làm dữ liệu tách đôi.

| | Máy chính (LAN) | Máy AWS (dự phòng) |
|---|---|---|
| PostgreSQL | bản chính, nơi ghi duy nhất | bản sao chỉ đọc, chạy liên tục |
| Manager, Nginx, cloudflared | chạy | đã cài sẵn, **để tắt** |
| Ollama (mô hình cục bộ) | chạy | không có |

Hai máy chỉ nói chuyện với nhau qua Tailscale. Không cổng nào (5432, 80, 443, 8005) mở ra Internet. Manager ở AWS
không bao giờ ghi vào PostgreSQL ở máy chính.

## 1. Tạo máy AWS mới (bạn tự làm trên AWS Console)

Máy cũ (`ip-172-31-32-238`, 13.237.214.161) từng chạy trang web có lỗ hổng bằng quyền root nên **không dùng lại**.

Dung lượng đã kiểm tra ngày 25/12/2026: cơ sở dữ liệu `larpdb` chiếm 1,04 GB (thư mục dữ liệu 1,1 GB, WAL 80 MB).
Bản sao cần khoảng 1,1 GB cộng tối đa 4 GB WAL giữ lại — dưới ngưỡng 10 GB, nên đĩa 20 GB là đủ. Ước tính đĩa trên
máy AWS: hệ điều hành ~2 GB, image Docker ~3 GB, swap 2 GB, cơ sở dữ liệu ~1–5 GB.

1. **EC2 → Launch instance**
   - Name: `larp-standby`
   - AMI: **Debian 13 (trixie)**, kiến trúc **64-bit (x86)**
   - Instance type: **t3.small** (2 vCPU, 2 GB RAM)
   - Key pair: dùng cặp khóa đang có (`key-debian-aws`) hoặc tạo cặp mới
2. **Network settings → Create security group**
   - Chỉ một luật vào: **SSH, TCP 22, Source = My IP**
   - Không thêm luật cho 80, 443, 5432, 8005. Tailscale tự đi ra ngoài, không cần mở cổng vào.
3. **Configure storage**: **20 GiB gp3**, mở **Advanced** → **Encrypted = Yes** (khóa mặc định `aws/ebs` là đủ)
4. **Launch**. Ghi lại Public IPv4.

Kiểm tra và cài đặt (từ máy chính):

```bash
scp -i ~/.ssh/key-debian-aws.pem scripts/standby/aws_bootstrap.sh admin@<IP_MÁY_MỚI>:
ssh -i ~/.ssh/key-debian-aws.pem admin@<IP_MÁY_MỚI> 'bash aws_bootstrap.sh'
```

Script cài Docker + Compose, Tailscale, 2 GB swap, và từ chối chạy nếu thấy dấu vết máy cũ. Sau đó đăng nhập
Tailscale (cần trình duyệt, cùng tài khoản với máy chính):

```bash
ssh -i ~/.ssh/key-debian-aws.pem admin@<IP_MÁY_MỚI> 'sudo tailscale up && tailscale ip -4'
```

Trong trang quản trị Tailscale nên tắt *key expiry* cho hai máy `blackhat-latitude-5411` và `larp-standby`, nếu
không sau 180 ngày bản sao sẽ mất kết nối.

**Lưu ý về mạng Tailscale hiện tại:** các máy lab dùng để tấn công (`kali`, `hacker`, `metasploitable3-ub1404`)
đang nằm chung tailnet với máy chính. PostgreSQL đã được cấu hình chỉ nhận đúng địa chỉ của máy dự phòng
(mục 2), nhưng nên thêm ACL trong Tailscale để chỉ `larp-standby` ↔ máy chính được nói chuyện ở cổng 5432.

### Gỡ Agent cũ rồi mới xóa máy cũ

Làm đúng thứ tự, vì token còn hiệu lực thì máy cũ vẫn đăng nhập lại được:

1. Dừng Agent trên máy cũ:
   `ssh -i ~/.ssh/key-debian-aws.pem admin@13.237.214.161 'sudo systemctl disable --now larp-agent larp-decoy vulnerable-web'`
2. Trên web: **Máy trạm** → chờ `ip-172-31-32-238` chuyển sang mất kết nối → bấm **Dọn dẹp offline**
   (hoặc xóa riêng máy đó).
3. Gỡ token trên máy chính (lệnh không in giá trị token):
   ```bash
   scripts/standby/go_token_agent.sh                    # xem tên các Agent đang có token
   scripts/standby/go_token_agent.sh ip-172-31-32-238   # gỡ; lặp lại với aws-debian-01 nếu cũng là máy cũ
   docker compose up -d manager                         # Manager đọc lại danh sách token
   ```
4. Trong Tailscale: xóa thiết bị `ip-172-31-32-238`.
5. Sau cùng mới **Terminate** máy cũ trên AWS và xóa Security Group cũ của nó.

## 2. Sao chép PostgreSQL

Dùng streaming replication có sẵn của PostgreSQL 16, kiểu **không đồng bộ** (`synchronous_standby_names` để
trống): máy chính ghi xong là trả lời ngay, không chờ máy AWS, nên AWS chậm hay mất mạng không làm chậm máy chính.

| Thành phần | Cấu hình |
|---|---|
| Tài khoản sao chép | `larp_repl`: chỉ `LOGIN` + `REPLICATION`, không phải superuser, không tạo được database hay role |
| Cổng PostgreSQL | Docker chỉ công bố ở `127.0.0.1:5432` (trước đây là `0.0.0.0:5432`) |
| Cổng trên Tailscale | dịch vụ `db-gate` mở `5432` trên đúng địa chỉ Tailscale của máy và **chỉ nhận kết nối từ địa chỉ Tailscale của máy bên kia** |
| `pg_hba.conf` | bỏ dòng mặc định `host all all all`; chỉ mạng compose của máy; quyền sao chép chỉ cho `larp_repl` |
| Replication slot | `larp_standby`, tạo lúc dựng bản sao |
| `max_slot_wal_keep_size` | `4GB` — bản sao tắt lâu thì máy chính chỉ giữ tối đa 4 GB WAL rồi bỏ slot; đĩa máy chính không đầy, bản sao phải dựng lại |

**Vì sao lọc địa chỉ Tailscale ở `db-gate` chứ không ở `pg_hba.conf`.** Đã thử thật trên máy chính (25/12/2026):
kết nối đi qua Tailscale tới cổng do Docker công bố hiện ra trong PostgreSQL với địa chỉ nguồn `172.18.0.1`
(cổng nối Docker), không phải địa chỉ `100.x` của máy gọi. Một dòng `pg_hba.conf` ghi địa chỉ Tailscale vì thế
không bao giờ khớp. `db-gate` chạy ở mạng của máy nên thấy địa chỉ nguồn thật; kết quả thử: máy được phép đi
tới PostgreSQL, một máy khác trong tailnet bị ngắt ngay và được ghi log, LAN và loopback không tới được cổng này.
Nên thêm một lớp nữa bằng ACL của Tailscale (bạn tự đặt trong trang quản trị):

```json
{"action": "accept", "src": ["<địa chỉ Tailscale máy AWS>"], "dst": ["<địa chỉ Tailscale máy chính>:5432"]},
{"action": "accept", "src": ["<địa chỉ Tailscale máy chính>"], "dst": ["<địa chỉ Tailscale máy AWS>:5432,22"]}
```

### Thiết lập

Trên **máy chính** (đã chạy ngày 25/12/2026; chạy lại được, chỉ reload chứ không khởi động lại PostgreSQL):

```bash
scripts/standby/thiet_lap_sao_chep.sh     # sao lưu pg_dump vào ~/larp-backups trước, rồi mới đổi cấu hình
```

Khi đã có máy AWS, khai báo trong `.env` của **mỗi máy** (máy AWS thì đảo hai địa chỉ và đặt `LARP_NODE=aws`):

```
LARP_NODE=main
SELF_TAILSCALE_IP=<100.x của máy này>
PEER_TAILSCALE_IP=<100.x của máy bên kia>
```

rồi `docker compose up -d db-gate` trên máy chính. Trên **máy AWS**:

```bash
scripts/standby/tao_ban_sao.sh            # pg_basebackup từ máy chính + tạo slot + chạy ở chế độ chỉ đọc
```

### Theo dõi độ trễ

```bash
scripts/standby/hoi_vai_tro.sh                       # máy nào đang là chính
scripts/standby/do_tre_ban_sao.sh                    # một lần
scripts/standby/do_tre_ban_sao.sh --lan 5 --cach 10  # đo 5 lần
scripts/standby/do_tre_ban_sao.sh --canh-bao 60      # mã thoát 2 nếu mất kết nối hoặc trễ quá 60 giây (cho cron)
```

"Trễ đo được" là thời gian từ lúc máy chính ghi xong một giao dịch tới lúc bản sao phát lại xong đúng giao dịch
đó (script ghi một giao dịch rỗng rồi hỏi bản sao cho tới khi thấy). Số này gồm cả thời gian mỗi lượt hỏi qua
Tailscale, nên là cận trên của độ trễ thật.

## 3. Cài sẵn Manager ở máy AWS

`docker-compose.standby.yml` không có Ollama. Mặc định chỉ chạy `db` (bản sao) và `db-gate`; `manager`, `frontend`
(Nginx) và `cloudflared` thuộc profile `active` nên **đã cài sẵn nhưng tắt** — chỉ `scripts/chuyen_sang_aws.sh` bật.
Các dịch vụ này lấy nguyên định nghĩa từ `docker-compose.yml` (`extends`), nên hai máy luôn cùng danh sách biến
môi trường; tệp standby chỉ ghi phần khác: không build, không mount `docker.sock`, cổng chỉ ở `127.0.0.1`.

Đưa sang máy AWS (chạy trên máy chính, đi qua Tailscale):

```bash
scripts/standby/day_sang_aws.sh
```

Script này: chép mã ở đúng commit đang dùng (`git archive HEAD`, ghi mã commit vào `.larp_version`); chép image
đã build ở máy chính (`docker save | ssh docker load` — máy AWS 2 GB RAM không build); tạo `.env` cho máy AWS từ
`.env` máy chính, đặt quyền 600, rồi so dấu vân tay của `NETWORK_AGENT_TOKENS`, `JWT_SECRET_KEY`,
`OPERATOR_SESSION_KEY` giữa hai máy mà không in giá trị. Nếu máy chính chưa có `JWT_SECRET_KEY` /
`OPERATOR_SESSION_KEY` (đang dùng khóa tạm), script tự sinh — khi đó cần `docker compose up -d manager` trên máy
chính và mọi người đăng nhập lại một lần.

Chạy lại script này sau mỗi lần cập nhật mã ở máy chính, để máy dự phòng không bị lệch phiên bản.

### Khi không có Ollama

Máy AWS đặt `AI_ANALYST_FORCE_LOCAL=true` và trỏ `OLLAMA_URL` tới một địa chỉ từ chối kết nối ngay:

- Câu hỏi về sự cố mà cây ý định trả lời được (là gì, nguy hiểm cỡ nào, vào đường nào, nên làm gì…): trả lời như
  bình thường, vì phần này tính từ bằng chứng, không cần mô hình.
- Câu cần mô hình: trả lời bằng phần tính từ bằng chứng và ghi rõ *"Mô hình AI tạm thời không có trên máy đang
  chạy"* (lý do `llm_unavailable`). Không tự chuyển sang Gemini — đã có kiểm thử đơn vị chặn mọi lời gọi đám mây.
- Trợ lý CVE (dữ liệu công khai) vẫn dùng mô hình đám mây như ở máy chính.
- Không dùng được trên máy dự phòng: làm giàu luật từ kho PoC (`poc_corpora` không chép sang) và giám sát container
  qua `docker.sock`.

## 4. Chuyển sang máy AWS (do người bấm)

Không có gì tự động chuyển máy. Khi máy chính hỏng, bạn SSH vào máy AWS và chạy:

```bash
cd ~/larp && scripts/chuyen_sang_aws.sh
```

| Bước | Script làm gì | Dừng lại khi |
|---|---|---|
| 1 | Hỏi PostgreSQL máy chính qua Tailscale (3 lần, cách 5 giây) và hỏi trang công khai `/health` | Máy chính còn trả lời → **không chuyển**, thoát mã 2. Tailscale hỏng nhưng trang công khai vẫn có Manager trả lời → không chuyển, không có cờ nào vượt được. Không hỏi được cả hai → bắt bạn gõ `CO` xác nhận máy chính đã tắt hẳn. |
| 2 | `pg_promote` bản sao thành bản chính, ghi dấu `.larp_role/promoted` (ai chạy, lúc nào, lý do) | `pg_promote` lỗi → chưa bật dịch vụ nào. |
| 3 | Bật Manager (các việc nền chạy trong Manager), đợi `/health`; rồi bật Nginx, đợi `/health` qua Nginx | Manager không đạt `/health` → **không bật tunnel**. |
| 4 | Bật cloudflared sau cùng, cùng `CLOUDFLARE_TUNNEL_TOKEN`; đợi trang công khai có Manager trả lời | — |

Script in số giây ở từng mốc và số sự cố trước/sau. Chạy lại script sau khi bị ngắt giữa chừng là an toàn: nếu máy
đã được thăng, nó chỉ bật tiếp các dịch vụ còn thiếu.

**Chuyển có chủ đích khi máy chính còn bật** (bảo trì máy chính): trên máy chính chạy
`docker compose stop cloudflared manager`, rồi trên máy AWS chạy
`scripts/chuyen_sang_aws.sh --may-chinh-da-tat-manager`. Script tự kiểm tra lại: máy chính không còn kết nối nào
tới cơ sở dữ liệu ứng dụng, trang công khai không còn Manager trả lời, và bản sao đã phát lại hết dữ liệu của máy
chính (không mất dữ liệu). Thiếu một điều kiện là không chuyển.

**Vì sao mất mạng vài phút không gây "hai máy cùng là chính":** máy AWS chỉ lên làm chính khi có người chạy script
và gõ xác nhận; máy chính thì trước khi bật Manager luôn hỏi máy AWS (phần 5). Điểm yếu còn lại là con người: nếu
máy chính chỉ mất mạng mà bạn vẫn gõ `CO`, hai máy sẽ cùng ghi cho tới khi máy chính hỏi lại được máy AWS.

Agent không cần đổi cấu hình: Agent nối tới `wss://edr.alwayready.id.vn/ws/agent`, tức qua tunnel; tunnel chạy ở
máy nào thì Agent nối về máy đó.
