# Hướng dẫn demo cho hội đồng — LARP EDR (dừng ở DDoS)

Chuỗi tấn công thật, ở mỗi bước cho hội đồng thấy **phát hiện → giải thích (hỏi AI) → ứng phó**.

Chuỗi: **nmap dò cổng → brute mật khẩu admin web → upload `backdoor.py` → reverse shell (root) → hping3 SYN flood (DDoS)**. Dừng ở DDoS.

- Script điều khiển (chạy ở **máy tấn công** `192.168.0.128`): [`scripts/demo_committee.sh`](../../scripts/demo_committee.sh)
- Dashboard: <https://edr.alwayready.id.vn/>
- Máy nạn nhân `192.168.0.135` (web `:5000`, eth1 SYN `172.16.212.4`) · tài khoản web: `admin` / `admin123`

---

## 0. Chuẩn bị (làm một lần, trước khi hội đồng vào)

**a) Máy nạn nhân** (`192.168.0.135`, Agent chạy root) — bật chế độ demo SYN:
```bash
cd ~/lan-active-response-platform
sudo bash vps_up.sh --syn-demo      # đặt tcp_syncookies=0 + rp_filter=0 + LARP_SYN_STATS=1
```
Đọc bảng tóm tắt nó in ra, **ghi nhớ "Cổng demo"** (máy này là **80**) và "IP đích SYN" (`172.16.212.4`).

**b) Dashboard → Detection Rules** (lọc category **NETWORK**): xác nhận luật **DDoS SYN Flood (Random Forest)** (`ddos_syn_flood_ml`) **đang bật**. (Luật seed sẵn; KHÔNG tạo bằng AI Harvest.)

**c) Chế độ phản ứng** — trang **Settings**:
- Chạy chuỗi Màn 1→4 ở **Bán tự động (Semi-Auto)**: hệ thống phát hiện + giải thích + **đề xuất** ứng phó, analyst bấm duyệt. Giữ nguyên kết nối để chuỗi tấn công chạy hết.
- Để trống phần "Full Auto" lúc này — sẽ bật ở **mục 5 (demo tự động)** cuối cùng.

> ⚠ **Vì sao không bật Full Auto ngay từ đầu:** Full Auto sẽ **tự chặn IP `192.168.0.128`** ngay ở Màn 1/Màn 2 → Màn 3 (reverse shell) không kết nối được nữa. Nên demo chuỗi ở Semi-Auto, rồi mới khoe Full Auto tự chặn ở cuối.

**d) Kiểm tra nhanh** (máy Manager):
- Log manager có `SYN flood: đã nạp mô hình (9 đặc trưng).`
- Web sống: `curl -s -o /dev/null -w '%{http_code}' http://192.168.0.135:5000/login` → `200`.
- (DDoS) mở sẵn một cửa sổ theo dõi mô hình chấm điểm: `docker compose logs -f manager | grep synflood`

**e) Chạy demo** (máy tấn công):
```bash
VICTIM=192.168.0.135 ATTACKER=192.168.0.128 bash scripts/demo_committee.sh      # cả chuỗi
# hoặc một màn:  bash scripts/demo_committee.sh 2
```
Mỗi màn: in mục tiêu → **chờ Enter** → chạy lệnh → in gợi ý.

---

## Màn 1 — Dò quét cổng (recon)

- **Tấn công:** `nmap -sT -p- -sV` + vài HTTP request vào web.
- **Phát hiện:** sự cố `network_service_scanning` (~65đ), MITRE **T1046**; tab Bằng chứng liệt kê cổng bị chạm + cổng mở (thấy **5000 (web)** — mục tiêu các màn sau).
- **Hỏi AI** (trả lời tức thì — Tier 1):
  - *"đây là kiểu tấn công gì?"*
  - *"quét cổng này từ IP nào, chạm vào bao nhiêu cổng?"*
  - *"vì sao incident này có điểm này?"*
  - *"còn thiếu dữ liệu gì để kết luận?"*
- **Khắc phục:** tab **Trợ lý ứng phó AI** → đề xuất **Chặn IP `192.168.0.128`**. Semi-Auto: *chỉ xem đề xuất, CHƯA bấm duyệt* (giữ kết nối cho các màn sau). Giải thích với hội đồng: "ở Full Auto bước này tự chặn, tự gỡ sau 30 phút".

## Màn 2 — Brute mật khẩu admin web

- **Tấn công:** thử tuần tự từ điển 35 mật khẩu cho `admin` (mật khẩu thật `admin123` ở **cuối**), mỗi lần cách `BRUTE_DELAY` giây (mặc định 1s).
- **Phát hiện:** sự cố `authentication_brute_force` (~75đ) trên `flask_web`; tab Diễn biến: nhiều lần thất bại từ cùng IP `192.168.0.128`. (Nếu dò tới `admin123` thì thành `brute_force_success`, 85đ.)
- **Hỏi AI** (tức thì):
  - *"tấn công từ IP nào?"*
  - *"điểm 75 này từ đâu ra?"* → mở khối **"Phép tính khớp điểm"**, bấm tên luật để nhảy tới rule thật.
  > Câu *"vì sao là dò mật khẩu"* và *"đã phản ứng gì"* phải gọi mô hình (~1 phút trên CPU) — nên hỏi trước giờ demo để cache, hoặc tránh hỏi trực tiếp trên sân khấu.
- **Khắc phục (Semi-Auto):** Trợ lý ứng phó AI → đề xuất **Chặn IP** nguồn — xem, chưa duyệt (sẽ khoe tự chặn ở mục 5).

## Màn 3 — Upload `backdoor.py` → reverse shell (root)

- **Tấn công:** 3.1 đăng nhập web bằng `admin123`; 3.2 upload `backdoor.py` → `/tmp/uploads/`; 3.3 mở listener `nc`, chèn lệnh qua `/ping` **chạy chính file vừa upload** → shell root quay về. **Hội đồng gõ trực tiếp** `whoami; id; uname -a; cat /etc/shadow | head` để kiểm chứng; **Ctrl+C** để đóng shell, sang màn sau.
- **Phát hiện:** sự cố `Web Application Compromise` (~85đ, CRITICAL):
  - Tab **Cây tiến trình**: `Flask(app.py) → sh → python(backdoor.py) → bash`, node độc hại nổi đỏ, có line nối cha→con.
  - Tab **Diễn biến**: "Upload file đáng ngờ" + SHA-256, "Thực thi file vừa upload", "Kết nối điều khiển ngược".
- **Hỏi AI** (tất cả Tier-1, tất định, < 0,5 giây — hỏi live thoải mái):
  - *"đây là loại tấn công gì?"* → "Command injection, Reverse shell".
  - *"chuỗi tiến trình nào đáng ngờ?"* → liệt kê `app.py → sh → python(backdoor.py) → bash`, chỉ đúng PID giữ socket `→ 192.168.0.128:4444`.
  - *"có thực thi mã hoặc kết nối ra ngoài (reverse shell) không?"* → nêu kết nối ra `192.168.0.128:4444` và PID giữ socket.
  - *"vì sao mức CRITICAL?"* → phân rã điểm: Upload (+10) + Command Injection (+20) + web sinh shell (+25) + thực thi file upload (+25) + reverse shell/C2 (+30) + chạy root (+15) = 125 → trần 100.
  - *"rule nào đã khớp?"* → 6 luật thành phần của chuỗi web.
- **Khắc phục:** Trợ lý ứng phó AI, duyệt theo thứ tự:
  1. **Dừng tiến trình** `python backdoor.py` (hệ thống kiểm lại PID + thời điểm khởi tạo trước khi diệt → không diệt nhầm PID tái dùng).
  2. **Chặn IP** `192.168.0.128`, và/hoặc **Cô lập máy** nếu nghi đã bị chiếm sâu.

## Màn 4 — SYN flood (DDoS) — phát hiện bằng Random Forest

- **Tấn công:** bắn vào **đúng cổng demo** (máy này = **80**, cổng có luật chống dội ngược):
  ```bash
  SYN_PORT=80 bash scripts/demo_committee.sh 4
  ```
  Script tự tiền kiểm cổng mở; nếu đóng sẽ cảnh báo. Lệnh thực: `hping3 -S -p 80 --rand-source -i u200 -I ens36 172.16.212.4`, ~25s. **KHÔNG dùng `--flood`.**
  > Cổng mặc định của script là 5000; phải đổi về cổng `vps_up.sh` đã chọn (xem `/etc/larp-agent/syn_demo.port`). Bắn nhầm 5000 có thể rò gói giả nguồn ra ngoài lab và tín hiệu không đẹp.
- **Theo dõi mô hình chấm điểm trực tiếp** (cửa sổ log đã mở ở mục 0d):
  ```
  state=NORMAL → SUSPECT → DEFENDING   prob≈0.70   listen_drops_rate ~2900/s   action=ENABLE_DEFENSE
  ```
- **Phát hiện:** sự cố `Ddos syn flood` (**85đ, CRITICAL**, bỏ qua EMA), MITRE **T1499.001**; bằng chứng: `detector=random_forest`, `model_confidence`, 9 đặc trưng cửa sổ (nổi bật `listen_drops_rate`).
- **Hỏi AI** (tức thì):
  - *"đây là kiểu tấn công gì?"*
  - *"vì sao incident này có điểm này?"*
- **Khắc phục:** Trợ lý ứng phó AI → duyệt **`syn_protect`** trên máy nạn nhân (bật `tcp_syncookies` + giới hạn tốc độ SYN, tự gỡ sau 600s). Sau đó **bắn lại một đợt** để hội đồng thấy số gói lọt vào giảm hẳn.

---

## 5. Demo ỨNG PHÓ TỰ ĐỘNG (Full Auto) — làm sau cùng

Cho hội đồng thấy hệ thống **tự chặn không cần người**:
1. Trang **Settings** → chọn chế độ **Auto (Full Auto)** → **Save** (ghi `auto_response_enabled=true`).
2. Chạy lại brute force: `bash scripts/demo_committee.sh 2` (hoặc `BRUTE_DELAY=2 …` cho chậm, rõ hơn).
3. Giữa chừng LARP EDR **tự chặn IP** `192.168.0.128`; các request sau không kết nối được → script in:
   ```
   🛑 BỊ CHẶN sau N lần thử: LARP EDR (Full Auto) đã chặn IP 192.168.0.128 — KHÔNG lấy được mật khẩu "admin123".
   ```
   → Chứng minh: chặn có hiệu lực, **kẻ tấn công không dò ra mật khẩu**. Chặn tự gỡ sau 30 phút (hoặc gỡ tay ở Trợ lý ứng phó).

> Nếu script vẫn dò ra `admin123` (không bị chặn) ⇒ **Full Auto chưa được Save**, hoặc chặn chậm hơn tốc độ dò → tăng `BRUTE_DELAY`.

---

## 6. Demo AI TẠO RULE (Rule Assistant)

Vào **Rule Assistant / Detection Studio → Tạo rule bằng mô tả**, dán nguyên văn (tiếng Việt):

> **Cảnh báo mức cao khi một tiến trình dịch vụ web trên Linux (app.py, apache2, nginx, httpd) sinh ra tiến trình con là shell (sh, bash, dash).**

- **AI hiểu ra (xem lại được trước khi lưu):** Nền tảng `Linux` · Tiến trình cha kết thúc bằng `app.py`/`apache2`/`nginx`/`httpd` · Tiến trình con kết thúc bằng `sh`/`bash`/`dash` · Mức `high`.
- **Kiểm chứng:** validator đạt (Precision/Recall/FPR trên bộ mẫu), **dry-run 24h** khớp đúng chuỗi web→shell ở Màn 3.
- Chốt **Tạo rule & bắt đầu giám sát**.

Prompt dự phòng (nếu muốn bám sát ví dụ gợi ý sẵn): *"báo khi nginx sinh shell chạy whoami"*.

---

## Dọn dẹp sau demo (máy nạn nhân)

```bash
sudo bash vps_up.sh --syn-demo-down     # trả tcp_syncookies + rp_filter, gỡ chain SYN
# nếu đã mở tường lửa demo:
iptables-restore < /etc/larp-agent/iptables.before-open.v4
```
Trên Dashboard: gỡ chặn IP `192.168.0.128` (nếu còn), đưa Settings về chế độ mong muốn.

## Biến môi trường của script

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `VICTIM` | `192.168.0.135` | máy nạn nhân (web/quản lý) |
| `ATTACKER` | tự suy ra | IP máy tấn công |
| `WEB_PORT` | `5000` | cổng web nạn nhân |
| `BRUTE_DELAY` | `1` | giây giữa hai lần thử mật khẩu (Màn 2) |
| `SYN_TARGET` | `172.16.212.4` | đích SYN flood (eth1) |
| `SYN_IFACE` | `ens36` | card mạng tấn công |
| `SYN_PORT` | `=WEB_PORT` | cổng đích SYN — **đặt = cổng `--syn-demo` đã chọn (máy này: `SYN_PORT=80`)** |
| `SYN_SECS` | `25` | thời lượng mỗi đợt SYN |

## Nếu một màn không ra sự cố / không chặn

- **Full Auto không chặn:** chưa **Save** chế độ Auto ở trang **Settings** (khác với "kích hoạt rule" ở Detection Studio — đó chỉ là phát hiện). Kiểm: Dashboard hiển thị sự cố = phát hiện OK; chặn hay không là do **chế độ phản ứng**.
- **SYN flood không tạo sự cố:** chưa chạy `--syn-demo` (còn syncookies/rp_filter), chưa bật luật `ddos_syn_flood_ml`, hoặc **bắn nhầm cổng** (phải trùng `/etc/larp-agent/syn_demo.port`). Xem log `grep synflood`: `syn_recv_max` và `listen_drops_rate` đều 0 lúc bắn = tín hiệu không tới (sai cổng/card).
- **Brute web không báo:** web chưa sống ở cổng 5000; hoặc dò ra quá nhanh (giữ `BRUTE_DELAY≥1`).
- **Reverse shell không về:** listener `nc` chưa bind kịp — script đợi 2 giây; mạng chậm thì tăng `sleep` trong 3.3.
