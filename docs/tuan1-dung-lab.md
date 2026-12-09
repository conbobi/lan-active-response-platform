# LARP EDR – Tuần 1: Dựng lab 3 máy Kali (hướng dẫn chi tiết)

> File này dành cho Hiệp, An, Thắng. Mỗi người tự dựng một lab 3 máy trên máy
> của mình. Làm tuần tự từ Ngày 1 đến Ngày 7. Kẹt quá 30 phút ở một bước thì
> nhắn nhóm kèm ảnh chụp lỗi.

---

## 0. Trước khi bắt đầu: hiểu "IP đặt ở đâu"

Đây là chỗ hay sai nhất, nên đọc kỹ phần này trước.

Mỗi máy có **hai loại IP khác nhau**, đừng nhầm:

1. **IP LAN của chính máy đó** — đặt bằng lệnh `nmcli` trên card mạng lab (`eth1`).
   Mỗi máy một số khác nhau.
2. **IP của Manager mà máy khác trỏ tới** — máy nạn nhân phải biết IP Manager để
   Agent gửi dữ liệu về.

Bảng quy ước chung của nhóm (ai cũng dùng đúng các số này):

| Máy | IP LAN của nó (đặt trên eth1) | Nó cần biết IP máy nào khác |
| --- | --- | --- |
| Kali 3 · Manager | `10.10.10.10` | Không cần |
| Kali 2 · Victim | `10.10.10.101` | Phải biết IP Manager `10.10.10.10` |
| Kali 1 · Attacker | `10.10.10.66` | Không cần |
| Máy thật (máy bạn) | `10.10.10.1` (tự nhận) | Mở Dashboard ở `http://10.10.10.10` |

Ba chỗ phải điền IP, nhớ cho đúng:

| Điền ở đâu | Trên máy nào | Điền gì |
| --- | --- | --- |
| Lệnh `nmcli ... ipv4.addresses` | Cả 3 máy | **IP LAN của chính máy đó** |
| `MANAGER_URL` trong `/etc/larp-agent/network.env` | Chỉ Victim | **IP của Manager**: `ws://10.10.10.10:8005/ws/agent` |
| Trình duyệt | Máy thật | **IP của Manager**: `http://10.10.10.10` |

---

## 1. Lịch 7 ngày

| Ngày | Việc | Xong khi |
| --- | --- | --- |
| 1 · Thứ Năm 10/12 | Chuẩn bị, tải phần mềm, tìm hiểu công cụ | Trả lời được "máy nào chạy gì" |
| 2 · Thứ Sáu 11/12 | Tạo 3 máy ảo, mạng LAN riêng, đặt IP tĩnh | 3 máy ping được nhau (snapshot `01-clean`) |
| 3 · Thứ Bảy 12/12 | Dựng Manager | Mở được Dashboard, `/health` trả `200` |
| 4 · Chủ Nhật 13/12 | Dựng Agent, trỏ về Manager | `victim-01` hiện online trên Dashboard |
| 5 · Thứ Hai 14/12 | Làm quen Dashboard, tạo cảnh báo thử | Thấy ít nhất 2 cảnh báo do mình tạo |
| 6 · Thứ Ba 15/12 | Việc riêng theo vai trò | Nộp sản phẩm riêng |
| 7 · Thứ Tư 16/12 | Nghiệm thu cả nhóm (30 phút qua Meet) | Mỗi người demo lab của mình |

---

## 2. Máy nào chạy gì

Chỉ **máy nạn nhân** chạy `vps_up.sh`. Manager dùng **Docker Compose**. Máy tấn
công **không cài gì** từ repo.

| Máy | Chạy cái gì | Lệnh / file chính |
| --- | --- | --- |
| Kali 3 · Manager | FastAPI, PostgreSQL, Dashboard (trong Docker) | `.env` + `docker compose up --build -d` |
| Kali 2 · Victim | Dịch vụ `larp-agent` và `vulnerable-web` | `/etc/larp-agent/network.env` + `sudo bash vps_up.sh` |
| Kali 1 · Attacker | Công cụ có sẵn của Kali | `nmap`, `hydra`, `sqlmap`, `curl` |

**Agent không tự tìm được Manager.** Mặc định service trỏ tới địa chỉ Cloudflare
`wss://edr.alwayready.id.vn/ws/agent`. Trong lab cô lập (không internet, không
Cloudflare) địa chỉ này không tới được, nên Agent sẽ không gửi dữ liệu về — đúng
triệu chứng "agent-kali không gửi data" lần trước. Phải trỏ Agent về IP Manager
trong LAN bằng file `network.env` (xem Ngày 4).

---

## 3. Ngày 1 – Chuẩn bị và tìm hiểu công cụ

Ngày đầu chưa cài gì vào máy ảo. Chỉ kiểm tra máy thật, tải file, và hiểu mình
sắp dựng gì.

### 3.1. Máy thật cần gì

| Máy ảo | RAM | CPU | Đĩa |
| --- | --- | --- | --- |
| Kali 3 · Manager | 4 GB | 2 | 40 GB |
| Kali 2 · Victim | 2 GB | 2 | 25 GB |
| Kali 1 · Attacker | 2 GB | 2 | 25 GB |
| **Cộng** | **8 GB** | | **90 GB trống** |

- Máy thật nên có **16 GB RAM**. Máy 8 GB thì chỉ bật Manager + Victim, Attacker
  bật khi cần tấn công.
- Bật ảo hóa trong BIOS (Intel VT-x hoặc AMD-V). Kiểm tra trên Windows:
  Task Manager → Performance → CPU → dòng *Virtualization: Enabled*.
- **Không chạy AI (Ollama)** trong tuần 1 — mô hình cần thêm ~8 GB RAM.

### 3.2. Phần mềm cần tải

- [ ] Phần mềm máy ảo: **VMware Workstation Pro** (miễn phí cá nhân, tải từ trang
  Broadcom) hoặc **VirtualBox 7**. Cả nhóm dùng chung một loại.
- [ ] Ảnh Kali dựng sẵn từ https://www.kali.org/get-kali/#kali-virtual-machines
  (chọn đúng bản VMware hoặc VirtualBox). Tải **1 lần**, giải nén 3 lần vào 3 thư mục.
- [ ] **7-Zip** để giải nén file `.7z`.
- [ ] Quyền truy cập repo LARP (Tiến thêm vào repo, hoặc gửi file zip).

### 3.3. Kiến thức cần tìm hiểu (~3 giờ)

| Chủ đề | Cần hiểu đến mức | Tự kiểm tra |
| --- | --- | --- |
| Máy ảo | Snapshot là gì; NAT, Host-only, Bridged khác nhau ra sao | Vì sao lab không dùng Bridged? |
| Lệnh Linux | `sudo`, `nano`, `ip a`, `ping`, `curl`, `systemctl status`, `journalctl -u` | Xem log một service thế nào? |
| Git | `git clone`, `git pull` | Lấy code mới nhất thế nào? |
| Docker | Image, container, `docker compose up / ps / logs / down` | Container lỗi thì xem log ở đâu? |
| LARP | Agent, Manager, Dashboard làm gì; heartbeat, telemetry | Agent gửi dữ liệu về đâu, bằng giao thức gì? |

**Sản phẩm ngày 1:** mỗi người gửi vào nhóm 5 dòng tự viết "máy nào chạy gì và vì
sao", kèm ảnh chụp *Virtualization: Enabled*.

---

## 4. Ngày 2 – Tạo 3 máy ảo và mạng LAN riêng

**Kết quả cuối ngày:** 3 máy Kali có IP tĩnh trong dải `10.10.10.0/24`, ping được
nhau, và máy thật ping được Manager.

### 4.1. Tạo mạng Host-only 10.10.10.0/24

- **VMware:** Edit → Virtual Network Editor → *Change Settings* → chọn
  **VMnet1 (Host-only)** → Subnet IP `10.10.10.0`, mask `255.255.255.0` →
  **bỏ tick** *Use local DHCP service* → Apply. Máy thật tự nhận `10.10.10.1`.
- **VirtualBox:** File → Tools → Network Manager → *Host-only Networks* → Create →
  *Configure Adapter Manually*: `10.10.10.1` / `255.255.255.0` → **tắt** *DHCP Server* → Apply.

### 4.2. Mở 3 máy Kali

1. Giải nén ảnh Kali vào 3 thư mục: `Kali1-Attacker`, `Kali2-Victim`, `Kali3-Manager`.
2. Mở từng máy (VMware: file `.vmx`; VirtualBox: Machine → Add, file `.vbox`),
   đổi tên cho khớp thư mục.
3. Chỉnh RAM và CPU theo bảng ở Ngày 1.
4. Lần đầu bật, VMware hỏi *moved or copied* → chọn **I Copied It** (để 3 máy có
   MAC khác nhau). Chọn sai thì 3 máy trùng MAC, mạng chập chờn.

### 4.3. Gắn 2 card mạng cho mỗi máy

| Card | Kiểu | Dùng để | Tên trong Kali |
| --- | --- | --- | --- |
| Card 1 | NAT | Tải gói, clone repo, build Docker | `eth0` |
| Card 2 | Host-only (VMnet1 / mạng vừa tạo) | Mạng lab | `eth1` |

**Không dùng Bridged:** web mồi trên máy nạn nhân có lỗ hổng thật; Bridged sẽ đưa
nó ra mạng nhà hoặc mạng trường.

### 4.4. Đặt IP tĩnh — đây là bước điền IP LAN của từng máy

Đăng nhập `kali` / `kali`, mở Terminal. **Mỗi máy điền IP của CHÍNH NÓ:**

**Trên Kali 3 (Manager) — điền `10.10.10.10`:**

```bash
passwd                                        # đổi mật khẩu mặc định
sudo hostnamectl set-hostname larp-manager
nmcli con show                                # tìm tên kết nối gắn với eth1
sudo nmcli con mod "Wired connection 2" ipv4.method manual ipv4.addresses 10.10.10.10/24
sudo nmcli con up "Wired connection 2"
ip a                                          # eth1 phải hiện 10.10.10.10/24
```

**Trên Kali 2 (Victim) — làm y hệt nhưng điền `10.10.10.101`** và hostname
`larp-victim`.

**Trên Kali 1 (Attacker) — điền `10.10.10.66`** và hostname `larp-attacker`.

Lưu ý:
- Nếu tên kết nối khác "Wired connection 2", dùng đúng tên mà `nmcli con show` in ra.
- **Không đặt gateway cho `eth1`**, để Internet vẫn đi qua `eth0` (card NAT).

### 4.5. Kiểm tra và chụp snapshot

```bash
ping -c 3 10.10.10.10     # từ Victim và Attacker
ping -c 3 10.10.10.101    # từ Manager và Attacker
ping -c 3 google.com      # vẫn có Internet qua card NAT
```

Trên máy thật mở CMD gõ `ping 10.10.10.10`. Mọi thứ thông thì **tắt cả 3 máy và
chụp snapshot tên `01-clean`**.

---

## 5. Ngày 3 – Dựng Manager (Kali 3)

Manager phải chạy **trước** Agent. Tất cả lệnh dưới đây chạy trên **Kali 3**.

### 5.1. Cài Docker và Git

```bash
sudo apt update
sudo apt install -y docker.io docker-compose git
sudo systemctl enable --now docker
sudo usermod -aG docker $USER     # xong thì đăng xuất rồi đăng nhập lại
docker compose version            # báo lỗi thì thử: docker-compose version
```

Nếu chỉ `docker-compose` (có gạch nối) chạy được, thì mọi lệnh sau thay
`docker compose` bằng `docker-compose`.

### 5.2. Lấy code

```bash
git clone <địa-chỉ-repo> larp && cd larp
cp .env.example .env
```

### 5.3. Sinh các khóa và token

Chạy từng lệnh, **chép kết quả ra giấy** để lát điền vào `.env`:

```bash
# Token cho Agent victim-01 (dùng ở cả Manager và Victim)
python3 -c "import secrets; print(secrets.token_urlsafe(32))"

# Khóa JWT cho đăng nhập Dashboard (>= 32 ký tự)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"

# Khóa phiên operator (>= 32 ký tự)
python3 -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 5.4. Điền file `.env` — chỗ quan trọng nhất

```bash
nano .env
```

Sửa đúng những dòng sau (các dòng khác giữ mặc định):

```dotenv
POSTGRES_PASSWORD=<mật-khẩu-tự-đặt-mạnh>

JWT_SECRET_KEY=<khóa-JWT-vừa-sinh>
OPERATOR_SESSION_KEY=<khóa-phiên-vừa-sinh>

# Token Agent là JSON {"agent_id": "token"} — KHÔNG phải token rời.
# agent_id ở đây phải trùng AGENT_ID trong network.env của Victim.
NETWORK_AGENT_TOKENS={"victim-01": "<token-agent-vừa-sinh>"}

# Thêm IP Manager vào CORS để mở Dashboard từ máy thật không bị chặn:
CORS_ALLOWED_ORIGINS=["http://localhost","http://127.0.0.1:5173","http://10.10.10.10"]
```

Ba chỗ dễ sai:
- `NETWORK_AGENT_TOKENS` phải là JSON hợp lệ: có `{ }`, có dấu nháy kép, có dấu hai
  chấm. Sai một dấu là Manager không đọc được.
- Khóa `victim-01` trong JSON này sẽ phải **trùng** `AGENT_ID` ở Ngày 4.
- Giá trị token trong JSON phải **trùng** `LARP_NETWORK_AGENT_TOKEN` ở Ngày 4.

**Không bao giờ** đưa file `.env` lên Git hay gửi vào nhóm chat.

### 5.5. Chạy Manager

```bash
docker compose up --build -d      # lần đầu mất 10–20 phút
docker compose ps                 # mọi container phải Up / running
curl http://localhost:8005/health # phải ra 200
docker compose logs -f --tail=50  # xem log khi lỗi, Ctrl+C để thoát
```

### 5.6. Kiểm tra từ máy khác

- Trên máy thật: mở trình duyệt vào `http://10.10.10.10` → thấy Dashboard.
- Trên Victim: `curl http://10.10.10.10:8005/health` → phải ra `200`.
  **Chưa được bước này thì chưa sang Ngày 4.**

Xong thì chụp snapshot Kali 3 tên `02-manager`.

---

## 6. Ngày 4 – Dựng máy nạn nhân và Agent (Kali 2)

Việc quan trọng nhất hôm nay: tạo file `network.env` để Agent gửi về Manager
`10.10.10.10`.

### 6.1. Lấy code

```bash
sudo apt install -y git
git clone <địa-chỉ-repo> larp && cd larp
curl http://10.10.10.10:8005/health    # phải ra 200 trước khi làm tiếp
```

### 6.2. Trỏ Agent về Manager — đây là chỗ điền IP Manager

Agent đọc config từ `/etc/larp-agent/network.env` (file này ghi đè cấu hình mặc
định trong service). Cần đúng 3 biến:

```bash
sudo install -d -m 700 /etc/larp-agent
sudo nano /etc/larp-agent/network.env
```

Nội dung file — chú ý: `MANAGER_URL` điền **IP của Manager**, không phải IP máy này:

```ini
MANAGER_URL=ws://10.10.10.10:8005/ws/agent
AGENT_ID=victim-01
LARP_NETWORK_AGENT_TOKEN=<token-đã-sinh-ở-ngày-3>
```

Ba điều phải khớp với Manager:

| Biến ở Victim (`network.env`) | Phải khớp với gì ở Manager (`.env`) |
| --- | --- |
| `MANAGER_URL` → `10.10.10.10` | IP LAN của máy Manager |
| `AGENT_ID` → `victim-01` | **khóa** trong `NETWORK_AGENT_TOKENS={"victim-01": ...}` |
| `LARP_NETWORK_AGENT_TOKEN` | **giá trị** token trong JSON đó |

Lưu ý: dùng `ws://`, **không phải** `wss://` — trong lab không có chứng chỉ TLS.
Nếu token không khớp, Manager từ chối kết nối và Agent không lên online.

```bash
sudo chmod 600 /etc/larp-agent/network.env
```

### 6.3. Chạy script cài Agent

```bash
sudo bash vps_up.sh                     # cài cả Agent và web mồi
# sudo LARP_SKIP_WEB=1 bash vps_up.sh   # nếu chưa muốn chạy web mồi
```

Script chép `agent/` vào `/opt/larp-agent`, tạo venv, cài 2 service `larp-agent`
và `vulnerable-web`. Script cần Internet để tải thư viện, nên card NAT vẫn phải bật.

### 6.4. Kiểm tra

```bash
sudo systemctl status larp-agent vulnerable-web   # cả hai phải active (running)
sudo systemctl cat larp-agent                     # thấy dòng EnvironmentFile=/etc/larp-agent/network.env
sudo journalctl -u larp-agent -f                  # xem Agent kết nối, Ctrl+C để thoát
```

Trên Dashboard, máy `victim-01` phải hiện **online** và có danh sách tiến trình.
Mỗi lần sửa `network.env` xong phải chạy `sudo systemctl restart larp-agent`.

### 6.5. Cắt Internet của máy nạn nhân

Agent chạy ổn thì **ngắt card 1 (NAT)** của Kali 2 (VMware: VM → Settings →
Network Adapter → bỏ tick *Connected*; VirtualBox: bỏ tick *Cable Connected*).
Từ giờ máy nạn nhân chỉ nói chuyện trong lab. Kiểm tra Agent vẫn online rồi chụp
snapshot `03-agent`.

---

## 7. Ngày 5 – Làm quen Dashboard

Hôm nay mỗi người tự tạo vài cảnh báo rồi xử lý như một SOC analyst. Mục tiêu là
hiểu luồng **tấn công → phát hiện → phản ứng**, không phải học để tấn công.

### 7.1. Quy tắc an toàn

- Chỉ nhắm vào `10.10.10.101` (máy nạn nhân của chính mình). Không chạy công cụ
  nào ra ngoài dải `10.10.10.0/24`.
- Mọi tài khoản, mật khẩu ở đây chỉ dùng trong lab, xóa sau khi xong.

### 7.2. Đi một vòng Dashboard (1 giờ)

Mở từng trang, ghi mỗi trang một dòng: trang để làm gì, ai dùng.

- [ ] Tổng quan · Máy trạm · Mạng của Agent
- [ ] Sự cố · Tiến trình
- [ ] Luật · Trợ lý viết luật · Threat Intel
- [ ] Chính sách · Hành động · Chặn IP · Cài đặt

Trong Cài đặt, xác nhận chế độ đang là **Semi-Auto** (cần người duyệt). Không bật
Full Auto trong tuần 1.

### 7.3. Tạo vài cảnh báo để quan sát

Dùng công cụ có sẵn của Kali, nhắm vào máy nạn nhân. Ghi lại **giờ bắt đầu** mỗi
bài để tuần 2 tính đúng/sai.

| Bài thử | Công cụ | Chờ thấy gì trên Dashboard |
| --- | --- | --- |
| Quét cổng máy nạn nhân | `nmap` | Cảnh báo quét cổng, điểm rủi ro tăng |
| Dò mật khẩu SSH | `hydra` với danh sách ngắn | Cảnh báo brute force, gợi ý chặn IP |
| Tạo tiến trình đáng ngờ | gõ tay một lệnh shell bất thường | Cảnh báo chuỗi tiến trình |

Để có tài khoản cho bài SSH, trên máy nạn nhân tạo một người dùng thử rồi bật
dịch vụ SSH. Xóa tài khoản này sau khi xong.

### 7.4. Xử lý cảnh báo như SOC analyst

Với mỗi cảnh báo vừa tạo:

1. Mở sự cố, đọc phần bằng chứng và điểm rủi ro.
2. Xem tiến trình hoặc IP liên quan.
3. Chọn một hành động (chặn IP hoặc diệt tiến trình), bấm duyệt, xem trạng thái
   lệnh chuyển sang thành công.
4. Hoàn tác (rollback) hành động đó để hiểu cả chiều ngược lại.

**Sản phẩm ngày 5:** mỗi người quay một đoạn màn hình ngắn tạo một cảnh báo và
duyệt một hành động, gửi vào nhóm. Xong thì chụp snapshot cả 3 máy tên `04-demo`.

---

## 8. Ngày 6 – Việc riêng theo vai trò

Đến đây cả ba đã có lab giống nhau. Mỗi người đi sâu vào phần hợp với mình, làm
trên lab của mình, không phụ thuộc người khác.

### Hiệp – backend
- [ ] Đọc code luồng nhận WebSocket `agent_ws.py` (HEARTBEAT, PROCESS_LIST, TELEMETRY_RISK)
- [ ] Vẽ sơ đồ từ lúc Agent gửi telemetry đến lúc tạo sự cố, ghi tên hàm chính
- [ ] Thử gọi một API (ví dụ danh sách sự cố) bằng trang `/docs` của FastAPI
- [ ] Ghi 3 chỗ trong code muốn hỏi thêm Tiến

### An – kiểm thử và tấn công
- [ ] Đọc trước 12 kịch bản ở tài liệu "Kế hoạch 4 tuần", đánh dấu cái đã biết làm
- [ ] Chạy thử 3 kịch bản đơn giản, ghi lại giờ và cảnh báo
- [ ] Tập viết một mục theo đúng định dạng `scenarios.yaml`
- [ ] Thử gắn nhãn đúng / báo nhầm cho vài cảnh báo

### Thắng – giao diện và báo cáo
- [ ] Rà soát giao diện theo danh sách ở tài liệu "Kế hoạch 4 tuần", ghi chỗ thiếu
- [ ] Dựng trang Đánh giá bằng file JSON mẫu (chưa cần API thật)
- [ ] Chụp chức năng hiện có để dùng cho báo cáo
- [ ] Thống nhất màu, chữ, cách gọi tên với Tiến

---

## 9. Ngày 7 – Nghiệm thu

Buổi ngắn ~30 phút qua Meet. Mỗi người chia sẻ màn hình demo nhanh lab của mình.
Coi như xong tuần 1 khi mỗi người tick đủ:

- [ ] 3 máy ảo ping được nhau trong dải `10.10.10.0/24`
- [ ] Manager mở được Dashboard từ máy thật
- [ ] Máy nạn nhân hiện **online** trên Dashboard
- [ ] Tạo được ít nhất 2 cảnh báo và duyệt được 1 hành động
- [ ] Máy nạn nhân đã ngắt card NAT
- [ ] Có đủ 4 snapshot: `01-clean`, `02-manager`, `03-agent`, `04-demo`
- [ ] Giải thích được bằng lời: máy nào chạy gì, Agent gửi dữ liệu về đâu

Mỗi người nói một điều khó nhất và một chỗ chưa hiểu, để Tiến bố trí hỗ trợ đầu
tuần 2.

---

## 10. Lỗi thường gặp

| Lỗi / triệu chứng | Nguyên nhân hay gặp | Cách thử |
| --- | --- | --- |
| 3 máy không ping được nhau | Mỗi máy một mạng khác, hoặc còn bật DHCP | Cả 3 dùng cùng Host-only; IP tĩnh cùng dải; `sudo ufw disable` để thử |
| Agent không lên online | `network.env` sai IP, hoặc còn `wss://` | `curl http://10.10.10.10:8005/health`; sửa file; `sudo systemctl restart larp-agent` |
| Agent báo từ chối kết nối | `AGENT_ID` hoặc token không khớp Manager | `AGENT_ID` = khóa JSON, token = giá trị trong `NETWORK_AGENT_TOKENS` |
| Dashboard mở được nhưng không hiện dữ liệu | Thiếu IP Manager trong CORS | Thêm `http://10.10.10.10` vào `CORS_ALLOWED_ORIGINS`, chạy lại `docker compose up -d` |
| Manager không đọc được token | `NETWORK_AGENT_TOKENS` sai JSON | Phải có `{ }`, nháy kép, dấu hai chấm: `{"victim-01": "abc"}` |
| `docker compose` không tìm thấy lệnh | Bản Docker cũ dùng `docker-compose` | Thay bằng `docker-compose` (có gạch nối) |
| `permission denied` khi gọi docker | Chưa vào nhóm `docker` | Đăng xuất rồi đăng nhập lại sau `usermod -aG docker` |
| Container cứ khởi động lại | Sai `.env`, hoặc Postgres chưa sẵn sàng | `docker compose logs -f` đọc dòng lỗi đầu tiên |
| Tải gói rất chậm / lỗi | Card NAT chưa bật khi đang cài | Bật lại card NAT trong lúc cài, chỉ ngắt sau khi xong |
| Mất sạch cấu hình sau khi thử sai | Quên chụp snapshot | Luôn chụp snapshot trước mỗi bước lớn; lỗi thì khôi phục snapshot gần nhất |

Khi nhắn nhóm, gửi kèm: đang làm bước nào, lệnh vừa gõ, và ảnh chụp toàn bộ màn
hình lỗi. Nói "không chạy được" thì không ai giúp được.