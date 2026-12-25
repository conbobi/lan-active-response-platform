# Hướng dẫn thu dữ liệu & huấn luyện phát hiện SYN flood

Tài liệu cho: người làm đồ án tự thu dữ liệu trong lab riêng.

Mục tiêu: thu đủ dữ liệu có nhãn để huấn luyện mô hình Random Forest phát hiện
SYN flood, rồi huấn luyện + đánh giá, tạo file mô hình cho hệ thống dùng.

> **An toàn — bắt buộc đọc:**
> - Chỉ chạy trong **lab riêng của bạn**. Tấn công chỉ nhắm vào **máy victim của bạn**.
> - Lưu lượng tấn công tạo bằng **hping3 chạy tay** từ **một máy lab KHÁC không cài Agent**.
> - **KHÔNG** dùng trang Attack và **KHÔNG** dùng lệnh `syn_flood` của hệ thống để thu dữ liệu.
> - Script thu dữ liệu chỉ **đọc /proc**, không gửi gì ra ngoài, không cần Agent đang chạy.

---

## 0. Chuẩn bị

Hai máy trong cùng mạng lab:

| Vai trò | Mô tả | Cài gì |
| --- | --- | --- |
| **Victim** | Máy sẽ chạy Agent khi demo (ví dụ `192.168.0.135`) | Có `agent/syn_stats.py`, `agent/synflood_collect.py` |
| **Attacker** | Máy lab tạo tấn công | `hping3`, `apache2-utils` (ab), `curl` — **không cài Agent** |

Trên victim, cần một dịch vụ TCP đang nghe để tấn công/để truy cập lành (ví dụ web
cổng 80 hoặc 5000). Mạng dùng để tấn công là **172.16.212.0/24** (eth1 của victim =
`172.16.212.4`); máy tấn công bắn qua giao diện **ens36**. Đặt biến cho gọn — mọi lệnh
mẫu bên dưới dùng đúng hai biến này, không ghi số cứng:

```bash
# Trên ATTACKER (bắn qua ens36 tới mạng lab 172.16.212.0/24):
VICTIM=172.16.212.4
PORT=80          # phải trùng cổng demo mà vps_up.sh --syn-demo đã in ra (80 hoặc 5000)
```

> Nếu bạn dùng `vps_up.sh --syn-demo`, bảng TÓM TẮT in ra đã cho sẵn **cổng demo** và
> **IP đích** — đặt `PORT`/`VICTIM` đúng theo đó.

### ⚠️ sysctl phải đúng cấu hình máy demo
Mô hình học theo hành vi counter của **đúng cấu hình sysctl** của victim. Hãy thu dữ
liệu với **chính cấu hình sysctl mà bạn sẽ dùng lúc demo**. Kiểm tra trên victim:

```bash
sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog net.core.somaxconn
```

Script thu dữ liệu tự đọc và lưu các giá trị này vào mỗi phiên; script huấn luyện
ghi chúng vào `model_card.json`. Nếu sau này bạn đổi sysctl thì nên thu lại dữ liệu.
Nếu các phiên có sysctl khác nhau, script huấn luyện sẽ **cảnh báo**.

---

## 1. Tám kịch bản (mỗi lượt phải có đủ)

| Kịch bản (`--scenario`) | Nhãn | Ý nghĩa |
| --- | --- | --- |
| `normal` | 0 | Truy cập HTTP bình thường, có nghỉ |
| `flash_crowd` | 0 | Nhiều client hợp lệ truy cập đồng thời (bắt tay TCP đầy đủ) |
| `benign_with_errors` | 0 | Lưu lượng lành lẫn lỗi tự nhiên (kết nối tới cổng đóng → RST) |
| `syn_low_rate` | 1 | SYN flood tốc độ thấp, một nguồn, **không giả IP** |
| `syn_spoofed` | 1 | SYN flood **giả IP nguồn** (`--rand-source`) |
| `syn_nospoof` | 1 | SYN flood **không giả IP** (IP nguồn thật) |
| `syn_pulsing` | 1 | SYN flood **ngắt quãng** (bật/tắt theo nhịp) |
| `mixed_attack_benign` | 1 | SYN flood đồng thời với client HTTP hợp lệ |

---

## 2. Bốn lượt chạy (3 huấn luyện + 1 holdout)

Thu **4 lượt**, mỗi lượt đủ **cả 8 kịch bản**. Lượt holdout (`run_4_holdout`) được
script huấn luyện giữ riêng để đánh giá — **không** dùng để chọn tham số.

| `--run` | Vai trò |
| --- | --- |
| `run_1_train` | Huấn luyện |
| `run_2_train` | Huấn luyện |
| `run_3_train` | Huấn luyện |
| `run_4_holdout` | Đánh giá độc lập |

**Mục tiêu khối lượng:** mỗi kịch bản ≥ **25–30 giây** → mỗi lượt ~8 × 28 ≈ 220 cửa
sổ → 4 lượt **≈ 900 cửa sổ** (đạt yêu cầu "vài trăm cửa sổ trở lên"). Thu nhiều hơn
càng tốt. Sau khi huấn luyện, script in **số cửa sổ theo từng nhãn và từng kịch bản**.

---

## 3. Cách thu một phiên

Mỗi phiên = một kịch bản của một lượt. Trình tự cho **một kịch bản tấn công**:

1. **Trên VICTIM**, bắt đầu thu (ví dụ `syn_spoofed`, lượt 1, 30 giây). Dùng Python của
   Agent (`/opt/larp-agent/venv/bin/python`), **không** phải `python3` hệ thống (Ubuntu
   14.04 chỉ có 3.4):
   ```bash
   cd /opt/larp-agent
   venv/bin/python synflood_collect.py --run run_1_train --scenario syn_spoofed \
       --duration 30 --out /var/lib/larp-agent/synflood/synflood_dataset.jsonl \
       --note "hping3 --rand-source -S -p $PORT -i u660"
   ```
2. **Ngay sau đó, trên ATTACKER**, chạy hping3 đúng kịch bản (bảng mục 4) trong
   khoảng thời gian tương ứng (hoặc `timeout 30 ...`).
3. Hết `--duration`, script tự dừng và ghi thêm vào file JSONL.

Với kịch bản **lành** (`normal`, `flash_crowd`, `benign_with_errors`): chạy lệnh thu
tương tự rồi tạo **lưu lượng hợp lệ** (mục 4), **không** chạy hping3.

> Gợi ý: luôn ghi cùng một `--out` để mọi phiên dồn vào một file dataset.
>
> **Cách dễ hơn — dẫn từng bước cả lượt:** trên VICTIM chạy
> `cd /opt/larp-agent && venv/bin/python synflood_run.py --run run_1_train --victim-ip $VICTIM --port $PORT --attacker-iface ens36`.
> Nó in sẵn lệnh hping3/ab cho từng kịch bản (đúng `$VICTIM`/`$PORT`), chờ bạn Enter,
> đếm ngược, và cho làm lại riêng từng kịch bản.
>
> ⚠️ **Bắt buộc ép giao diện hping3.** Khi máy tấn công có nhiều IP/giao diện (ens33,
> ens36, tailscale…), hping3 **tự chọn nhầm `lo`** nên gói SYN không rời máy → victim
> thấy `syn_recv=0` dù bạn đã bắn (nhìn dòng `HPING … (lo …)` là biết). Luôn thêm
> `-I ens36` vào lệnh hping3 (hoặc truyền `--attacker-iface ens36` cho `synflood_run.py`
> để nó tự chèn). Đúng thì dòng hping3 in `HPING … (ens36 …)`.
>
> ⚠️ **Không dùng `hping3 --flood`.** Tốc độ tối đa (hàng trăm nghìn gói/giây) có thể
> làm **treo** victim yếu (Metasploitable, kernel 3.13). Các kịch bản dưới đã giới hạn
> tốc độ bằng `-i uNNN` — đủ tạo tín hiệu mà không hạ máy.

---

## 4. Lệnh tạo lưu lượng (chạy trên ATTACKER)

> hping3 cần quyền root (`sudo`). `timeout <giây>` để tự dừng khớp `--duration`.
> Đặt thêm biến giao diện nối tới victim (xem cảnh báo mục 3) — mọi lệnh hping3 dùng `-I $IFACE`:
>
> ```bash
> IFACE=ens36     # giao diện máy tấn công ra mạng lab 172.16.212.0/24
> ```

**Kịch bản lành (nhãn 0):**

```bash
# normal: tuần tự + nghỉ
for i in $(seq 1 20); do curl -s -o /dev/null http://$VICTIM:$PORT/; sleep 1; done

# flash_crowd: nhiều client hợp lệ đồng thời (bắt tay đầy đủ)
ab -n 3000 -c 60 http://$VICTIM:$PORT/

# benign_with_errors: lành + lỗi cổng đóng tự nhiên
( for i in $(seq 1 20); do curl -s -o /dev/null http://$VICTIM:$PORT/; \
    curl -s -o /dev/null --max-time 1 http://$VICTIM:81/ ; sleep 1; done )
```

**Kịch bản tấn công (nhãn 1):**

```bash
# syn_low_rate: tốc độ thấp, không giả IP
sudo timeout 30 hping3 -I $IFACE -S -p $PORT -i u2500 $VICTIM

# syn_spoofed: giả IP nguồn
sudo timeout 30 hping3 -I $IFACE -S -p $PORT --rand-source -i u660 $VICTIM

# syn_nospoof: không giả IP (IP nguồn thật của attacker)
sudo timeout 30 hping3 -I $IFACE -S -p $PORT -i u400 $VICTIM

# syn_pulsing: ngắt quãng (lặp 4s bắn / 3s nghỉ trong 30s)
for i in 1 2 3 4; do sudo timeout 4 hping3 -I $IFACE -S -p $PORT --rand-source -i u400 $VICTIM; sleep 3; done

# mixed_attack_benign: tấn công + client hợp lệ song song
sudo timeout 30 hping3 -I $IFACE -S -p $PORT --rand-source -i u450 $VICTIM &
ab -n 3000 -c 40 http://$VICTIM:$PORT/ ; wait
```

> Chỉnh `-i uNNN` (micro giây giữa gói) để đổi tốc độ nếu máy lab mạnh/yếu khác nhau.
> **Không** hạ xuống `--flood` — dễ treo victim yếu. Ghi lại lệnh đã dùng vào `--note`
> để sau truy vết. Kiểm nhanh: dòng hping3 phải in `HPING … (ens36 …)`, **không** phải `(lo …)`.

---

## 5. Trình tự đầy đủ (gợi ý)

Lặp khối dưới cho **từng lượt** trong `run_1_train run_2_train run_3_train run_4_holdout`,
mỗi lần đổi `--run`:

```text
RUN = run_1_train            # rồi run_2_train, run_3_train, run_4_holdout
  normal               (victim thu) + curl lành              30s
  flash_crowd          (victim thu) + ab                     30s
  benign_with_errors   (victim thu) + curl + cổng đóng       30s
  syn_low_rate         (victim thu) + hping3 low             30s
  syn_spoofed          (victim thu) + hping3 --rand-source   30s
  syn_nospoof          (victim thu) + hping3 no-spoof        30s
  syn_pulsing          (victim thu) + hping3 pulsing         30s
  mixed_attack_benign  (victim thu) + hping3 + ab            30s
```

Tổng: 4 lượt × 8 kịch bản = **32 phiên**. Dồn hết vào
`/var/lib/larp-agent/synflood/synflood_dataset.jsonl` (thư mục bền — script tự tạo nếu
chưa có; **không** dùng `/tmp` vì mất khi reboot).

> Nếu bạn thu dữ liệu bằng **user thường** (không phải root) và không ghi được
> `/var/lib/larp-agent/`, script **tự chuyển** sang `~/.local/share/larp-agent/synflood/`
> (vẫn bền) và **in ra đường dẫn thực tế** ở dòng "ghi vào …". Cứ dùng đúng đường dẫn đó
> ở mọi phiên và khi copy sang container Manager để huấn luyện. Muốn chỉ định nơi khác thì
> truyền `--out /duong/dan/cua/ban.jsonl`.

---

## 6. Huấn luyện & đánh giá (trong container Manager)

Copy dataset vào thư mục `models` đã mount (`./models` → `/models` trong container),
hoặc trỏ `--data` tới đường dẫn phù hợp.

```bash
# (tùy chọn) cài matplotlib để xuất PNG ma trận nhầm lẫn:
docker compose exec manager pip install -r requirements-synflood-train.txt

# huấn luyện + đánh giá:
docker compose exec manager python scripts/synflood_train.py \
    --data /models/synflood_dataset.jsonl \
    --model-out /models/synflood_rf.joblib \
    --report-dir /models/synflood_eval
```

Script sẽ:
- Dựng cửa sổ 3s/bước 1s **bằng đúng `WindowBuffer` của Manager** (khớp hệt lúc chạy thật).
- **Giảm nhiễu nhãn:** với mỗi phiên **tấn công**, bỏ cửa sổ rơi vào **3 giây đầu** và
  **3 giây cuối** phiên (lúc hping3 chưa lên nhịp hoặc vừa tắt) và in **số cửa sổ đã loại**
  theo từng kịch bản. Phiên lành giữ nguyên.
- In **số cửa sổ theo nhãn / lượt / kịch bản**.
- Huấn luyện **Random Forest** (chọn tham số bằng GroupKFold theo lượt) và chạy 3 mốc
  so sánh trên **cùng tập holdout**: **ngưỡng tĩnh trên từng đặc trưng**, **hồi quy
  logistic**, **cây quyết định**.
- Xuất:
  - `/models/synflood_rf.joblib` — mô hình + `feature_names` + `sklearn_version` + **sysctl** (cho hệ thống dùng).
  - `/models/synflood_eval/synflood_model_comparison.csv` — bảng precision/recall/F1/FPR.
  - `/models/synflood_eval/cm_*.png` — ma trận nhầm lẫn từng mô hình (nếu có matplotlib).
  - `/models/synflood_eval/model_card.json` — thẻ mô hình (sysctl, số cửa sổ, kết quả holdout).

---

## 7. Đưa mô hình vào hệ thống

1. Đảm bảo `AI_SYNFLOOD_MODEL_PATH` trỏ tới file mô hình (mặc định `/models/synflood_rf.joblib`).
2. Bật luật `ddos_syn_flood_ml` trong trang **Rules** (mặc định tắt). Nếu DB chưa có
   dòng luật, chạy seed một lần:
   ```bash
   docker compose exec -T db psql -U larp larpdb < manager/scripts/seed_ddos_syn_flood_ml.sql
   ```
3. Trên Agent của victim, bật module đếm: đặt biến môi trường `LARP_SYN_STATS=1` rồi
   chạy lại Agent.
4. Khi mô hình + luật đã bật và xác nhận tấn công, Manager tạo **sự cố** (MITRE
   **T1499.001**) kèm gợi ý `syn_protect` — ở chế độ Bán tự động vẫn **cần quản trị
   viên phê duyệt** (hành động `syn_protect` thuộc Giai đoạn 4).

---

## 8. Kiểm tra nhanh chất lượng

- Trong `model_card.json`: `holdout_metrics.random_forest` nên có **recall cao, FPR thấp**;
  so với 3 mốc để thấy RF tốt hơn (đưa bảng này vào báo cáo).
- `label_window_counts` phải có **cả nhãn 0 và 1**, mỗi bên vài trăm cửa sổ.
- `sysctl_consistent_across_sessions = true` (nếu false: có phiên thu khác cấu hình).
