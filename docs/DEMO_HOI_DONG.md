# Hướng dẫn demo cho hội đồng — LARP EDR

Kịch bản demo đi đúng một chuỗi tấn công thật, từ dò quét tới DDoS, và ở mỗi bước
cho hội đồng thấy hệ thống **phát hiện → giải thích (hỏi AI) → ứng phó**.

Chuỗi: **nmap dò cổng web → brute mật khẩu admin web → upload `backdoor.py` →
reverse shell (chạy file vừa upload) → hping3 SYN flood**.

- Script điều khiển (chạy ở **máy tấn công**): [`scripts/demo_committee.sh`](../scripts/demo_committee.sh)
- Dashboard: <https://edr.alwayready.id.vn/>
- Tài khoản web của máy nạn nhân (mục tiêu brute): `admin` / `admin123`

---

## 0. Chuẩn bị (làm một lần, trước khi hội đồng vào)

**Trên máy nạn nhân** (`192.168.0.135`, chạy Agent bằng root):

```bash
cd ~/lan-active-response-platform        # hoặc nơi đặt mã nguồn
sudo bash vps_up.sh --syn-demo           # bật rp_filter=0 + tcp_syncookies + LARP_SYN_STATS=1
```

Lệnh này in bảng tóm tắt: cổng demo, IP đích SYN (`172.16.212.4`), rp_filter trước→sau.
Không có bước này thì **mô hình không thấy được tín hiệu SYN flood** (gói bị rp_filter loại).

**Trên Dashboard:** trang **Detection Rules** (KHÔNG phải AI Harvest) → lọc category **NETWORK**
→ xác nhận luật **"DDoS SYN Flood (Random Forest)"** (`ddos_syn_flood_ml`) đang **bật**.
Luật này đã được seed sẵn trong bảng `detection_rules` (bật mặc định); không cần tạo mới và
KHÔNG tạo bằng AI Harvest — AI Harvest sinh Sigma `process_creation` ở kho khác, bộ phát hiện
SYN flood ML không đọc từ đó. Nếu lỡ tắt, chỉ cần gạt công tắc bật lại.

**Kiểm tra nhanh** (trên máy Manager):
- Log manager có dòng `SYN flood: đã nạp mô hình (9 đặc trưng).`
- Web nạn nhân sống: `curl -s -o /dev/null -w '%{http_code}' http://192.168.0.135:5000/login` → `200`.

**Chạy demo** (trên máy tấn công `192.168.0.128`):

```bash
VICTIM=192.168.0.135 ATTACKER=192.168.0.128 bash scripts/demo_committee.sh
# bắt đầu thẳng một màn:  bash scripts/demo_committee.sh 4
```

Mỗi màn: in mục tiêu → **chờ Enter** → chạy lệnh → in gợi ý xem gì / hỏi gì / ứng phó gì.

---

## Màn 1 — Dò quét cổng (recon)

- Lệnh: `nmap -sS` (SYN) và `nmap -sF` (FIN lén).
- **Xem:** sự cố `network_service_scanning` (~65đ); tab Bằng chứng kỹ thuật liệt kê cổng + loại gói.
  Chỉ ra cổng **5000 (web)** — mục tiêu các màn sau.
- **Hỏi AI:** *"quét cổng này từ IP nào, chạm vào bao nhiêu cổng?"*
- **Ứng phó:** ở Full Auto hệ thống tự *Chặn IP* nguồn quét (tự gỡ sau 30 phút).

## Màn 2 — Brute mật khẩu admin web

- Script thử tuần tự một từ điển, mật khẩu thật `admin123` ở cuối, mỗi lần cách 1 giây
  để Agent kịp phát hiện brute **trước khi** dò ra.
- **Xem:** sự cố `Authentication brute force` (~75đ) trên dịch vụ `flask_web`;
  tab Diễn biến: N lần thất bại rồi 1 lần thành công từ cùng IP.
- **Hỏi AI:**
  - *"đăng nhập thất bại bao nhiêu lần, có lần nào thành công chưa?"*
  - *"điểm 75 này từ đâu ra?"* → mở khối **"Phép tính khớp điểm"**, bấm tên luật để nhảy tới rule thật.
- **Ứng phó:** Trợ lý ứng phó AI → *Chặn IP* nguồn (Bán tự động: cần phê duyệt).

## Màn 3 — Upload `backdoor.py` → reverse shell

- 3.1 đăng nhập web bằng mật khẩu vừa dò.
- 3.2 upload `backdoor.py` (reverse shell Python) → lưu `/tmp/uploads/backdoor.py`.
  → sự cố ghi **"Upload file đáng ngờ"** + SHA-256.
- 3.3 mở listener `nc`, rồi chèn lệnh qua `/ping` **chạy chính file vừa upload** → shell quay về.
  **Hội đồng gõ trực tiếp vào shell** (`whoami; id; uname -a; cat /etc/shadow | head`) để kiểm chứng.
  Gõ xong **Ctrl+C** để đóng shell, demo tự sang màn sau.
- **Xem:** sự cố `Web Application Compromise` (~85đ): command injection → chạy file upload → root → kết nối ra ngoài.
  - Tab **Cây tiến trình**: `Flask(app.py) → sh → python(backdoor.py) → bash`, node độc hại nổi đỏ, có line nối cha→con.
  - Tab **Diễn biến**: "Thực thi file vừa upload" + "Kết nối điều khiển ngược" có bằng chứng.
- **Hỏi AI:**
  - *"backdoor.py được chạy từ tiến trình nào, SHA-256 là gì?"*
  - *"có kết nối ra ngoài (reverse shell) không, tới IP:cổng nào?"*
- **Ứng phó:** *Dừng tiến trình* python backdoor.py (kiểm PID + thời điểm khởi tạo) → *Chặn IP* → hoặc *Cô lập máy*.

## Màn 4 — SYN flood (DDoS) phát hiện bằng Random Forest

- Điều kiện: đã chạy `--syn-demo` và bật luật `ddos_syn_flood_ml` (mục 0).
- Lệnh: `hping3 -S -p 5000 --rand-source -i u200 -I ens36 172.16.212.4`, bắn ~25s rồi tự dừng.
  **KHÔNG dùng `--flood`** (treo máy nạn nhân nhân cũ); `-i u200` (~5000 gói/s) đủ để mô hình bắt.
- **Xem:** sự cố `Ddos syn flood` (**85đ, CRITICAL**, bỏ qua EMA): mô hình `prob≈1.0`, MITRE **T1499.001**.
  Tab Phân tích AI: 9 đặc trưng cửa sổ (syn_recv_max, listen_drops_rate…) + nhãn "tấn công".
- **Hỏi AI:**
  - *"vì sao sự cố này là SYN flood, dựa trên đặc trưng nào?"*
  - *"lưu lượng SYN đến từ một IP hay nhiều IP (giả nguồn)?"*
- **Ứng phó:** phê duyệt **`syn_protect`** trên máy nạn nhân (bật tcp_syncookies + giới hạn tốc độ SYN, tự gỡ sau 600s).
  Sau đó **bắn lại một đợt** để hội đồng thấy số gói lọt vào giảm hẳn.

## Màn 5 — Dịch vụ mạng sinh shell (UnrealIRCd backdoor)

- Bật luật `shell-from-network-daemon-parent` (monitoring) trước, rồi chạy exploit msf.
- **Xem:** rule khớp shell do `ircd` sinh ra (sống <1s vẫn bắt được vì chạy trên sự kiện exec).
- **Demo Rule Assistant:** sinh lại rule từ mô tả tiếng Việt → validator đạt + dry-run 24h ra số lần khớp thật.

## Màn 6 — Quét lỗ hổng CVE (trên Dashboard)

- Threat Intelligence / CVE → *Thu thập inventory* → *Kiểm tra lỗ hổng ngay*.
- Chỉ ra `proftpd 1.3.5` và `unrealircd 3.2.8.1` (có bằng chứng file) — đúng dịch vụ vừa khai thác.

---

## Dọn dẹp sau demo (trên máy nạn nhân)

```bash
sudo bash vps_up.sh --syn-demo-down     # trả rp_filter + tcp_syncookies, gỡ chain SYN
# nếu đã mở tường lửa demo:
iptables-restore < /etc/larp-agent/iptables.before-open.v4
```

## Biến môi trường của script (có thể chỉnh)

| Biến | Mặc định | Ý nghĩa |
| --- | --- | --- |
| `VICTIM` | `192.168.0.135` | máy nạn nhân (web/quản lý) |
| `ATTACKER` | tự suy ra | IP máy tấn công (listener reverse shell) |
| `WEB_PORT` | `5000` | cổng web nạn nhân |
| `SYN_TARGET` | `172.16.212.4` | đích SYN flood (eth1, mạng VM-to-VM) |
| `SYN_IFACE` | `ens36` | card mạng tấn công |
| `SYN_PORT` | `=WEB_PORT` | cổng đích SYN flood |
| `SYN_SECS` | `25` | thời lượng mỗi đợt SYN |

## Nếu một màn không ra sự cố

- **SYN flood không tạo sự cố:** chưa chạy `--syn-demo` (rp_filter còn =1 → gói bị loại), hoặc chưa bật luật `ddos_syn_flood_ml`, hoặc hping3 chọn nhầm card (phải thấy `-I ens36`, không phải `lo`).
- **Brute web không báo:** web chưa sống ở cổng 5000, hoặc dò ra mật khẩu quá nhanh (giữ khoảng cách 1 giây/lần như script đã làm).
- **Reverse shell không về:** listener `nc` chưa bind kịp — script đợi 2 giây; nếu mạng chậm, tăng `sleep` trong 3.3.
