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

Máy cũ (instance `i-0358ea74fe629ba8e`, tên máy `ip-172-31-32-238`, Tailscale 100.112.146.63) từng chạy trang web
có lỗ hổng bằng quyền root nên **không dùng lại**; máy này đang tắt và không bật lại.

Máy dự phòng hiện tại (tạo ngày 25/12/2026):

| | |
|---|---|
| Instance | `i-043c5ad6d422800c8`, tên máy `ip-172-31-40-33` |
| Hệ điều hành, kích cỡ | Debian 13 x86_64, đĩa 20 GB, RAM 1,9 GB, swap 2 GB |
| Địa chỉ Tailscale | `100.106.33.52` (máy chính: `100.113.42.95`) |
| Địa chỉ công khai | `13.237.214.161` — **địa chỉ này trước đây thuộc máy cũ, nay thuộc máy mới** |
| SSH | `ssh -i ~/.ssh/key-debian-aws.pem admin@100.106.33.52` (qua Tailscale) |

Phần dưới là cách tạo một máy như vậy, giữ lại để làm lại khi cần.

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

Trong trang quản trị Tailscale nên tắt *key expiry* cho hai máy `blackhat-latitude-5411` và `ip-172-31-40-33`, nếu
không sau 180 ngày bản sao sẽ mất kết nối.

**Lưu ý về mạng Tailscale hiện tại:** các máy lab dùng để tấn công (`kali`, `hacker`, `metasploitable3-ub1404`)
đang nằm chung tailnet với máy chính. PostgreSQL đã được cấu hình chỉ nhận đúng địa chỉ của máy dự phòng
(mục 2), nhưng nên thêm ACL trong Tailscale để chỉ `ip-172-31-40-33` ↔ máy chính được nói chuyện ở cổng 5432.

### Gỡ Agent cũ rồi mới xóa máy cũ

Làm đúng thứ tự, vì token còn hiệu lực thì máy cũ vẫn đăng nhập lại được:

1. Dừng Agent trên máy cũ:
   máy cũ đang tắt nên Agent của nó đã dừng. (Nếu có lúc phải bật lại máy cũ: địa chỉ `13.237.214.161` **không còn**
   trỏ tới nó; vào bằng địa chỉ Tailscale `100.112.146.63` rồi chạy
   `sudo systemctl disable --now larp-agent larp-decoy vulnerable-web`.)
2. Trên web: **Máy trạm** → chờ `ip-172-31-32-238` chuyển sang mất kết nối → bấm **Dọn dẹp offline**
   (hoặc xóa riêng máy đó).
3. Gỡ token trên máy chính (lệnh không in giá trị token):
   ```bash
   scripts/standby/go_token_agent.sh                    # xem tên các Agent đang có token
   scripts/standby/go_token_agent.sh ip-172-31-32-238   # gỡ; lặp lại với aws-debian-01 nếu cũng là máy cũ
   docker compose up -d manager                         # Manager đọc lại danh sách token
   ```
4. Trong Tailscale: xóa thiết bị `ip-172-31-32-238`.
5. Sau cùng mới **Terminate** máy cũ (`i-0358ea74fe629ba8e`) trên AWS và xóa Security Group cũ của nó.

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

## 5. Khi máy chính sống lại

Compose đặt `restart: unless-stopped`, nên máy chính bật lên là Docker tự chạy lại mọi container. Hai lớp chặn
việc "hai máy cùng ghi":

**Cổng gác vai trò** (`manager/app/role_guard.py`, chạy trước uvicorn trong container Manager, bật bằng
`ROLE_GUARD_ENABLED=true`):

| Máy | Chế độ | Manager được chạy khi | Không chạy khi |
|---|---|---|---|
| Máy chính | `ask-peer` | PostgreSQL máy AWS trả lời "tôi là bản sao" | Máy AWS trả lời "tôi là bản chính"; **hoặc không hỏi được** (trừ khi bật cờ ở mục "Tự chạy lại khi không hỏi được máy AWS"); hoặc PostgreSQL máy chính đang là bản sao |
| Máy AWS | `promoted-marker` | PostgreSQL máy AWS là bản chính **và** có dấu `.larp_role/promoted` do người chạy `chuyen_sang_aws.sh` ghi | Mọi trường hợp khác — máy AWS không bao giờ tự nhận là chính |

Khi bị giữ lại, cổng gác báo Telegram một lần cho mỗi lý do, ghi `.larp_role/status.json`, và hỏi lại mỗi 30 giây.
Khi Manager đang chạy, cổng gác vẫn hỏi định kỳ: nếu máy bên kia đã thành bản chính (hoặc dấu chuyển máy bị gỡ)
thì dừng Manager. Không hỏi được máy bên kia thì **không** dừng Manager đang chạy — mất mạng vài phút không gây
gián đoạn và không làm đổi vai.

**Cổng gác tunnel** (`deploy/cloudflared/entrypoint.sh`): cloudflared chỉ mở tunnel khi Manager của chính máy đó
đạt `/health`, và đóng tunnel nếu Manager ngừng trả lời quá 60 giây. Nhờ vậy máy chính bật lại không chen vào
tunnel mà máy AWS đang phục vụ.

Xem máy này đang ở trạng thái nào:

```bash
scripts/standby/hoi_vai_tro.sh          # PostgreSQL hai máy: ai là chính
cat .larp_role/status.json              # cổng gác: đang giữ hay cho chạy, vì sao
```

**Máy AWS tắt có chủ đích mà máy chính bật lại** thì máy chính không hỏi được ai, nên Manager bị giữ. Khi chắc
chắn máy AWS không phải máy chính:

```bash
scripts/standby/cho_may_chinh_chay.sh   # gõ CO để xác nhận; chỉ có giá trị tới lần bật máy kế tiếp
```

Script từ chối nếu máy AWS trả lời là bản chính, hoặc nếu trang công khai đang có một Manager khác trả lời.

### Tự chạy lại khi không hỏi được máy AWS (cờ, mặc định tắt)

Dấu của `cho_may_chinh_chay.sh` mất mỗi lần máy bật lại. Nếu máy chính khởi động lại đúng lúc máy AWS không hỏi được
(sự việc đêm 25–26/12/2026), Manager bị giữ với mã `peer_unreachable`, tunnel không mở, Cloudflare báo lỗi 1033, và hệ
thống dừng tới khi có người chạy script. Cờ dưới đây bỏ bước bấm tay đó:

```
ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=on        # trong .env của MÁY CHÍNH; không đặt = tắt
ROLE_GUARD_ALONE_CONFIRM_SECONDS=15            # tùy chọn, 0–120
```

| Máy chính quan sát được | Cờ tắt (mặc định) | Cờ bật |
|---|---|---|
| Máy AWS là bản sao | chạy | chạy |
| Máy AWS **là bản chính** | không chạy; Manager đang chạy bị dừng | **không chạy; Manager đang chạy bị dừng** (không đổi) |
| **Không hỏi được** máy AWS, Manager chưa chạy | giữ (`peer_unreachable`), chờ `cho_may_chinh_chay.sh` | hỏi lại trong 15 giây; vẫn không hỏi được thì **tự chạy** (`alone_by_policy`) và báo Telegram một lần |
| Không hỏi được máy AWS, Manager đang chạy | tiếp tục chạy | tiếp tục chạy |
| PostgreSQL máy chính là bản sao | không chạy | không chạy (không đổi) |

- **Chỉ máy chính dùng được cờ này.** Mã chỉ nhận cờ ở chế độ `ask-peer`. Máy AWS không nhận nó theo ba lớp:
  `day_sang_aws.sh` không chép khóa này sang, `docker-compose.standby.yml` đặt cứng là tắt, và chế độ `promoted-marker`
  bỏ qua cờ. Máy AWS vẫn chỉ chạy Manager sau khi người chạy `scripts/chuyen_sang_aws.sh`.
- **Hàm quyết định `decide()` không đổi.** Cờ chỉ đổi giá trị `alone_ok` truyền vào, tức chỉ đổi nhánh "không hỏi được".
- **Trạng thái và thông báo.** `.larp_role/status.json` ghi `alone_by_policy`: "Chạy một mình theo cấu hình vì không hỏi
  được AWS; sẽ tự dừng nếu thấy AWS là máy chính." Ba cổng gác của chế độ chia tải chỉ gửi một tin Telegram.
- **Hỏi lại trước khi chạy một mình.** Lúc máy vừa bật, Tailscale có thể chưa lên và lần hỏi đầu hỏng. Cổng gác hỏi lại 5
  giây một lần trong `ROLE_GUARD_ALONE_CONFIRM_SECONDS` giây; có câu trả lời "bản chính" trong khoảng đó thì không chạy.
- Các script đổi chế độ (`chia_tai.sh`, `lan_tls.sh`) hiểu cờ này: bật cờ thì chúng không còn từ chối tạo lại Manager
  chỉ vì không hỏi được máy AWS.

**Rủi ro còn lại, vì vậy cờ mặc định tắt.** Cờ đổi "không biết thì không chạy" thành "không biết thì chạy". Nếu ai đó đã
chuyển vai trò chính sang máy AWS, rồi máy chính bật lại đúng lúc **không hỏi được** máy AWS, thì máy chính chạy Manager
trên dữ liệu cũ của nó, mở tunnel, và **hai máy cùng ghi** vào hai cơ sở dữ liệu khác nhau:

- Thời gian chạy song song bằng **cả khoảng thời gian máy chính không hỏi được máy AWS**, cộng tối đa một chu kỳ hỏi
  (30 giây) sau khi hỏi được lại. Nếu chỉ là Tailscale lên chậm vài giây lúc bật máy thì 15 giây hỏi lại đã chặn được;
  nếu đường Tailscale giữa hai máy đứt lâu trong khi máy AWS vẫn phục vụ Internet thì chạy song song lâu bấy nhiêu.
- Khi thấy máy AWS là bản chính, cổng gác dừng Manager ở máy chính và báo Telegram. Dữ liệu máy chính ghi trong lúc đó
  không tự gộp vào máy AWS.

Cách dùng an toàn: chỉ bật cờ khi máy AWS thuần là máy dự phòng. **Ngay sau khi chạy `scripts/chuyen_sang_aws.sh`, bỏ
dòng cờ khỏi `.env` của máy chính** (hoặc để máy chính tắt hẳn) cho tới khi trả về bằng `scripts/tra_ve_may_chinh.sh`.

Bật: thêm dòng cờ vào `.env` máy chính rồi tạo lại các Manager theo đúng chế độ đang dùng
(`docker compose up -d --no-build manager manager2 worker` ở chế độ chia tải). Tắt: xóa dòng đó rồi tạo lại như trên.

#### Đo thật ngày 26/12/2026 (máy chính, chế độ chia tải, cổng nội bộ bật, mã `7245877`)

Cờ đã bật trên máy chính từ 11:05 ngày 26/12/2026. Lúc đo, máy AWS **đã chạy lại và hỏi được**, nên "không hỏi được" được
dựng bằng cách dừng riêng container `db-gate` ở máy AWS (cổng mà máy chính dùng để hỏi vai trò) trong 78 giây; máy AWS
không tắt và bản sao vẫn `streaming` suốt lúc đó. Dấu tay `.larp_role/allow_alone` được cất tạm để không che cờ.

| Việc | Số đo |
|---|---|
| Tạo lại ba Manager với image mới (11:05:58) | ba tiến trình healthy sau 21,9 s; cổng 80 không trả 200 trong 18 s |
| Dựng lại sự cố: `docker compose stop manager manager2 worker` (11:07:33) rồi `start` (11:07:37), **không chạy lệnh nào khác** | cổng 80 trả 200 sau **29 s** kể từ lệnh `start`; trang công khai sau **31 s**; Docker ghi cả ba healthy sau **36,6 s** |
| Agent thật trong lab | nối lại qua đường nội bộ lúc 11:08:17, tức 40 s sau lệnh `start` |
| Mã trạng thái | cả ba ghi `alone_by_policy` |
| Tin Telegram | **đúng một** dòng "đã gửi" (từ `worker`); `manager` và `manager2` ghi "đã được một container khác gửi" |
| Bật lại `db-gate` ở máy AWS (11:08:46) | 14 s sau cả ba về `peer_is_standby`; bản sao `streaming`, thiếu 0 byte |
| Chặn rồi gỡ `203.0.113.220`–`222` qua web | 3/3 và 3/3, 5,0–5,2 s, mỗi địa chỉ đúng một lệnh chặn và một lệnh gỡ |
| Pytest cả bộ (125 tệp, mỗi tệp một tiến trình) | 1.569 đạt; tập ca hỏng trùng mốc 25/12 (10 hỏng, 2 tệp lỗi nạp, 1 tệp quá giờ). Chạy 3 tệp song song có thêm 2 ca hỏng do tải (`test_threat_memory`, `test_qa_benchmark`); chạy riêng từng tệp thì hai ca đó đạt |

Trong 29 giây đó có 15 giây là cổng gác hỏi lại máy AWS trước khi chạy một mình; phần còn lại là Manager khởi động.
Trường hợp "máy AWS là bản chính" không thử bằng chuyển máy thật; nó được kiểm bằng `app/test/test_role_guard.py`
(46 ca đạt). Chưa thử bằng một lần tắt nguồn laptop thật khi máy AWS tắt thật.

#### Chặn nguyên nhân gốc: laptop tự tắt qua đêm

Nhật ký hệ thống đêm 25–26/12/2026 cho thấy máy **không ngủ** mà **mất nguồn đột ngột**: 22:31 trình quản lý nguồn của
XFCE gọi treo máy vì 15 phút không hoạt động (bị chặn do `sleep.target` đã che), 04:12 có lệnh ngủ đông (hỏng vì cùng
lý do), và nhật ký đứt giữa chừng lúc 04:22, không có trình tự tắt máy. Máy tắt tới 09:49. Pin chỉ còn 14 % dung lượng
thiết kế (9,7 Wh), nên mất điện lưới vài phút là tắt. Đây là suy luận từ nhật ký, chưa chứng minh được điện lưới đã mất.

Đã làm (cài đặt của người dùng, không cần quyền root):

```bash
xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/inactivity-on-ac -s 14    # 14 = không bao giờ; trước là 15 (phút)
# hoàn tác:
xfconf-query -c xfce4-power-manager -p /xfce4-power-manager/inactivity-on-ac -s 15
```

Có sẵn từ trước: `sleep.target`, `suspend.target`, `hybrid-sleep.target` đã bị che; đóng nắp chỉ khóa màn hình; Docker và
Tailscale tự chạy khi bật máy.

Cần quyền root, người quản trị tự chạy:

```bash
# 1. Che nốt hai đường ngủ đông còn mở
sudo systemctl mask hibernate.target suspend-then-hibernate.target
#    hoàn tác: sudo systemctl unmask hibernate.target suspend-then-hibernate.target

# 2. Pin cạn thì tắt máy sạch thay vì gọi một kiểu ngủ đã bị che (PostgreSQL được đóng đúng cách)
sudo sed -i.bak 's/^CriticalPowerAction=.*/CriticalPowerAction=PowerOff/' /etc/UPower/UPower.conf
sudo systemctl restart upower
#    hoàn tác: sudo cp /etc/UPower/UPower.conf.bak /etc/UPower/UPower.conf && sudo systemctl restart upower
```

Ngoài hệ điều hành: trong BIOS của máy (Dell Latitude 5411: Power Management → AC Behavior → Wake on AC) bật tự khởi
động khi có điện lại. Có mục đó cộng với cờ ở trên thì mất điện rồi có lại, hệ thống tự lên mà không cần ai bấm.

### Trả về máy chính

```bash
scripts/tra_ve_may_chinh.sh             # chạy trên máy chính
```

| Bước | Việc | Dịch vụ |
|---|---|---|
| 1 | Dựng lại PostgreSQL máy chính thành bản sao của máy AWS (`pg_basebackup`), đợi chép kịp. Dữ liệu cũ của máy chính được chép sang volume `…_truoc_ban_sao_<giờ>`, không xóa. | Máy AWS vẫn phục vụ |
| 2 | Hỏi xác nhận → tắt tunnel, Nginx, Manager ở AWS → đợi máy chính nhận đủ → gỡ dấu, tắt PostgreSQL ở AWS → thăng máy chính → bật Manager, Nginx, tunnel ở máy chính | **Gián đoạn** (script in số giây) |
| 3 | Dựng lại máy AWS thành bản sao của máy chính | Máy chính đã phục vụ lại |

Nếu ở bước 2 máy chính không nhận đủ dữ liệu trong 120 giây, script bật lại dịch vụ ở máy AWS và không đổi vai.
Script in số sự cố ở máy AWS lúc tắt và ở máy chính sau khi thăng; hai số khác nhau thì dữ liệu cũ ở máy AWS được
giữ lại thay vì bỏ.

Dữ liệu cũ của máy chính (bước 1) có thể chứa vài giây ghi cuối cùng chưa kịp sang AWS trước khi máy chính chết —
sao chép không đồng bộ chấp nhận mất phần này. Volume sao lưu giữ lại để tra cứu; xóa tay khi không cần nữa
(`docker volume ls | grep truoc_ban_sao`).

## 6. `/health` qua Nginx

Trước đây `/health` qua Nginx (và qua tunnel) rơi vào trang React nên luôn trả 200 dù Manager đã chết. Nay:

| Đường | Trả về |
|---|---|
| `GET /health` qua Nginx hoặc tunnel, Manager phục vụ được | `200 {"status":"ok"}` |
| Manager chết, bị cổng gác giữ lại, hoặc không nối được cơ sở dữ liệu | `503 {"status":"unavailable"}` |

Nginx chuyển `/health` tới `/healthz` của Manager (`manager/app/api/healthz.py`), endpoint này thử `SELECT 1`
(tối đa 3 giây) và chỉ trả trạng thái: không tên dự án, không phiên bản, không thông số pool hay lỗi kết nối. Mọi
lỗi 5xx đều được Nginx đổi thành cùng một câu trả lời 503. `/health` nội bộ của Manager (cổng 8005, có thông số
pool) giữ nguyên cho healthcheck của Docker và không đi qua Nginx.

Các script chuyển máy dùng chính câu trả lời này để biết "trang công khai có Manager thật trả lời hay không".

## 7. Thứ tự đưa vào chạy và nghiệm thu

Tình trạng 11:50 ngày 25/12/2026 (giờ VN): năm bước đưa vào chạy **đã xong**, bài nghiệm thu 1 đã đo. Máy chính là
bản chính, máy AWS là bản sao đang `streaming`, cổng gác vai trò bật trên cả hai máy. Bài 2–6 đã chạy vòng 1 ngày 25/12/2026, đều đạt; số đo từng bài ở [NGHIEM_THU_DU_PHONG.md](NGHIEM_THU_DU_PHONG.md). Vòng 2 và 3 của bài 2, bài 6 chưa chạy.

| # | Máy | Lệnh | Kết quả thật ngày 25/12/2026 |
|---|---|---|---|
| 0 | chính | `pg_dump` vào `~/larp-backups/` | `larpdb-20261225-112852.dump`, 75 MB, 77 bảng đọc lại được |
| 1 | chính | ghi `PEER_TAILSCALE_IP=100.106.33.52` vào `.env`, rồi `docker compose up -d db-gate` | `db-gate` mở `100.113.42.95:5432`, chỉ nhận từ `100.106.33.52`; từ máy AWS nối được |
| 2 | chính | `scripts/standby/day_sang_aws.sh` | mã ở commit `b20c294`; image: postgres 74 giây, Manager 2.197 MB trong 384 giây, frontend 16 giây, cloudflared 11 giây; `.env` quyền 600; ba khóa dùng chung giống nhau |
| 3 | AWS | `cd ~/larp && docker compose -f docker-compose.standby.yml up -d db-gate && scripts/standby/tao_ban_sao.sh` | `pg_basebackup` 449 giây; bản sao `streaming`, 228 sự cố (bằng máy chính), lệnh ghi thử bị từ chối (chỉ đọc) |
| 4 | chính | `scripts/standby/do_tre_ban_sao.sh --lan 5 --cach 10` | **Bài 1**, bảng dưới |
| 5 | chính | ghi `ROLE_GUARD_ENABLED=true` và `ROLE_GUARD_MODE=ask-peer` vào `.env`, rồi `docker compose up -d manager` | log `CHO CHẠY (peer_is_standby)`; Manager đạt `/health` sau 7 giây; trang công khai vẫn trả lời |

**Bài 1 — độ trễ bản sao, 5 lần cách nhau 10 giây:**

| Lần | Trạng thái | Còn thiếu | Trễ do PostgreSQL tự đo (`replay_lag`) | Trễ đo từ ngoài (gồm cả lượt hỏi) |
|---|---|---|---|---|
| 1 | streaming | 0 byte | 136 ms | 1.153 ms |
| 2 | streaming | 0 byte | 270 ms | 1.165 ms |
| 3 | streaming | 0 byte | 136 ms | 1.159 ms |
| 4 | streaming | 0 byte | 167 ms | 1.159 ms |
| 5 | streaming | 0 byte | 144 ms | 1.159 ms |

Số "đo từ ngoài" là cận trên: mỗi lượt hỏi máy AWS phải mở một kết nối mới qua Tailscale, mà hai máy đang đi qua
máy chuyển tiếp của Tailscale (DERP, ~130 ms mỗi chiều, ~17–24 Mbit/s) vì Security Group chỉ mở cổng 22. Muốn hai
máy nối thẳng thì phải mở thêm UDP 41641 vào máy AWS — chưa làm, vì đề bài yêu cầu chỉ mở cổng 22.

Chạy lại `scripts/standby/day_sang_aws.sh` sau mỗi lần cập nhật mã ở máy chính (image đã có thì không chép lại).

Nghiệm thu (Agent thật trong lab 172.16.212.0/24 phải đang bật):

| Bài | Cách làm | Ghi lại |
|---|---|---|
| 2 | máy chính: `docker compose down` (hoặc tắt nguồn) → AWS: `scripts/chuyen_sang_aws.sh` rồi `scripts/standby/do_agent_noi_lai.sh --tu <mốc>` → trả về bằng bài 6; lặp 3 lần | số giây script in ở từng mốc, số giây tới khi Agent nối lại, số sự cố trước/sau |
| 3 | đang ở AWS: chặn rồi gỡ 5 địa chỉ thuộc 203.0.113.0/24 trên trang Chặn IP | số lần thành công |
| 4 | đang ở AWS: bấm Chặn IP → Xác nhận trên Telegram | có chặn ngay không, có tin nhắn trùng không |
| 5 | AWS đang là chính → máy chính: `docker compose up -d` (hoặc bật nguồn) | `.larp_role/status.json` = `holding / peer_is_primary`, tunnel máy chính không mở, có tin Telegram |
| 6 | máy chính: `scripts/tra_ve_may_chinh.sh` | số sự cố AWS lúc tắt và máy chính sau khi thăng; số giây gián đoạn |

"Tắt hẳn máy chính" bằng `docker compose down` cho máy AWS cùng một hình ảnh như tắt nguồn (PostgreSQL, cổng gác
Tailscale và tunnel đều không còn trả lời), nhưng không kiểm được việc Docker tự khởi động lại container sau
khi bật máy; muốn kiểm phần đó thì khởi động lại máy chính thật ở bài 5.
