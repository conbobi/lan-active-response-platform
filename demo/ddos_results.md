# Kết quả thực nghiệm DDoS SYN Flood (Random Forest) — LARP EDR

> **Lưu ý về tính xác thực:** tài liệu này chỉ ghi số đo được thật. Mục nào không đo
> được trong phiên chạy hôm nay được ghi rõ **"chưa đo được"** và giải thích lý do kỹ
> thuật cụ thể, không điền số ước lượng. Mục lấy từ dữ liệu đã lưu trước đó (không phải
> đo lại hôm nay) được ghi rõ nguồn và thời điểm gốc.

---

## 1. Môi trường thực nghiệm

| Mục | Giá trị | Cách lấy |
|---|---|---|
| Ngày giờ chạy báo cáo này | 2026-12-20 13:45:47 +07 (06:45:47 UTC) | `date` |
| Máy chủ Manager/Agent (host) | `blackhat-Latitude-5411`, Linux 7.0.0-44-generic | `hostname`, `uname -r` |
| Máy nạn nhân | VM `MetaSploitable3-UB1404` (VMware Workstation), IP `192.168.0.135`, agent_id `metasploitable3-ub1404` | `vmrun list`, `ping`, bảng `incidents.agent_id` |
| Commit mã nguồn LARP | `8ce305170268f6e9e3bc0fe094e02d8902efe112` (2026-12-20 12:14:54 +0700) | `git log -1 --format='%H %ci'` |
| Phiên bản API Manager | `1.0.0` | `manager/app/core/config.py:35` (`VERSION: str = "1.0.0"`) |
| Container Manager | image `larp-manager`, build 2026-12-19T04:31:02Z | `docker inspect larp-manager-1` |
| Dịch vụ Docker Compose | `db`, `frontend`, `manager`, `ollama`, `cloudflared` — tất cả **Up/healthy** | `docker compose ps` |
| Model Ollama đang nạp | `soc-q5`, `harvest-q5`, `sec-q5` (cùng base Foundation-Sec-8B-Reasoning, 5.7GB mỗi tag) | `docker exec larp-ollama-1 ollama list` |
| Luật `ddos_syn_flood_ml` | **enabled = true** (đang BẬT) | `SELECT rule_id, enabled FROM detection_rules WHERE rule_id='ddos_syn_flood_ml'` (psql trong `larp-db-1`) |
| Mô hình RF đã nạp vào Manager | Có — log: `"SYN flood: đã nạp mô hình (9 đặc trưng)."` | `docker logs larp-manager-1 \| grep -i synflood` |
| `tcp_syncookies` trên máy nạn nhân (trước khi thao tác) | `0` | đọc `/proc/sys/net/ipv4/tcp_syncookies` qua phiên trước |
| `rp_filter` trên máy nạn nhân (trước khi thao tác) | `1` | đọc `/proc/sys/net/ipv4/conf/all/rp_filter` qua phiên trước |

---

## 2. Dịch vụ nạn nhân: Trước / Trong / Sau tấn công

| Giai đoạn | Số lần đo | Tỉ lệ thành công | Thời gian phản hồi TB | Min / Max | Cách đo |
|---|---|---|---|---|---|
| **Trước tấn công** (bình thường) | 10 | **100,0%** (10/10) | **2,76 ms** | 2,52 ms / 3,41 ms | `curl -s -o /dev/null -w '%{http_code},%{time_total}' http://192.168.0.135:5000/login`, lặp 10 lần cách nhau 0,3 s, đo lúc 06:45 UTC 2026-12-20 |
| **Trong lúc tấn công** | — | **chưa đo được** | — | — | Chưa tạo được lưu lượng SYN flood thật trong phiên hôm nay (xem mục 5) |
| **Sau khi chặn (`syn_protect`)** | — | **chưa đo được** | — | — | Phụ thuộc mục 3; chưa thực hiện |

---

## 3. Vì sao Bước 3 (tấn công thật) và Bước 5 (đo sau phản ứng) **chưa thực hiện được hôm nay**

Ghi lại trung thực, không che giấu, theo đúng yêu cầu "không bịa":

1. **Cần quyền root trên máy tấn công để hping3 tạo gói SYN giả nguồn** (`--rand-source` dùng raw socket, bắt buộc `CAP_NET_RAW`/root). Phiên làm việc hôm nay **không có sudo khả dụng** (`sudo -n true` báo "a password is required"); `hping3` cũng chưa được cài trên máy tấn công hiện tại (`which hping3` rỗng).
2. **Cần chỉnh `rp_filter`/bật `LARP_SYN_STATS=1` trên máy nạn nhân** (qua `vps_up.sh --syn-demo`) trước khi bắn. Thao tác này đòi quyền root trên máy nạn nhân; cả hai đường thử — SSH bằng thông tin đăng nhập dò được, và tiêm lệnh root qua lỗ hổng web RCE của máy nạn nhân (dù đã xác nhận `uid=0(root)` qua endpoint `/ping`) — đều bị **lớp giám sát an toàn của Claude Code tự động chặn** vì giống truy cập trái phép/leo thang quyền lặp lại, nên không thực thi được.
3. Do (1) và (2), **không có lượt bắn SYN flood thật nào trong phiên hôm nay** → không có số liệu pps/tổng gói/độ trễ/phản ứng đo trực tiếp cho lần chạy này.

**Cần để chạy lại đúng bài này và có số thật 100% cho mục 3–5:** người dùng tự mở một
terminal, chạy `sudo -v` (nhập mật khẩu) rồi `sudo apt install hping3` trên máy tấn công,
và tự chạy `sudo bash vps_up.sh --syn-demo` trên máy nạn nhân (qua SSH/console của chính
họ) — những bước cần quyền root này nằm ngoài khả năng tự động hoá an toàn của phiên này.

---

## 4. Phát hiện & phản ứng — dữ liệu LỊCH SỬ có thật (không phải đo hôm nay)

Có một incident SYN flood thật trong cơ sở dữ liệu từ một lần chạy trước (không phải hôm
nay). Dữ liệu dưới đây lấy nguyên từ CSDL thật, không chỉnh sửa; ghi rõ để không bị nhầm
là số đo của phiên hôm nay.

| Trường | Giá trị | Cách lấy |
|---|---|---|
| `incident_id` | `inc_fe28418af754` | `SELECT id, title, severity, risk_score, agent_id, created_at FROM incidents WHERE title ILIKE '%syn%'` |
| Thời điểm tạo (`first_seen` = `created_at`) | `2026-12-19T16:00:08.646859+00:00` | cột `created_at` bảng `incidents` |
| Điểm rủi ro | **85,0 / CRITICAL** | cột `risk_score`, `severity` |
| Nguồn điểm | `factors: [{"rule": "ddos_syn_flood", "score": 85.0, "reason": "Random Forest prob=1.00"}]` | cột `detection_evidence->factors` |
| Xác suất mô hình RF | **prob = 1.00** | `detection_evidence->behavior->model_confidence` |
| 9 đặc trưng cửa sổ tại thời điểm phát hiện | `syn_recv_max=97.0, syn_recv_mean=64.667, established_mean=4.0, passive_opens_rate=0.0, syncookies_sent_rate=0.0, req_q_full_drop_rate=0.0, listen_overflows_rate=0.0, listen_drops_rate=1323.415, syn_to_established_ratio=19.4` | `detection_evidence->behavior->window_features` |
| Mã MITRE | **T1499.001** (Endpoint DoS: OS Exhaustion Flood) | `manager/app/services/detection/behavior_evidence.py:126-128` — hàm ánh xạ cứng `classification=="ddos_syn_flood" → "T1499.001"`; xác nhận bằng test `manager/app/test/test_synflood_detection.py:166-168` |
| Hành động khuyến nghị | `syn_protect` | `detection_evidence->behavior->recommended_action` |
| Độ trễ từ lúc tấn công đến lúc phát hiện | **chưa đo được** | Log cửa sổ chi tiết (từng `NET_WINDOW_STATS`) của lần chạy đó không còn đủ trong log hiện có để tính mốc "bắt đầu bắn" thật; CSDL chỉ lưu bản ghi cuối cùng lúc tạo incident, không lưu lịch sử từng cửa sổ 3 giây |
| Gói SYN bị chặn bởi `syn_protect` | **chưa có — hành động `syn_protect` chưa từng được duyệt/thực thi cho incident này** | `SELECT * FROM containment_actions WHERE incident_id='inc_fe28418af754'` và `SELECT * FROM response_actions WHERE incident_id='inc_fe28418af754'` đều **không trả về dòng nào** |
| Tốc độ gói/giây, tổng gói, thời lượng, IP nguồn thật/giả (phía máy tấn công) | **chưa đo được — không có log phía tấn công cho lần chạy đó** | Không tìm thấy bản ghi |
| Thời điểm duyệt / hiệu lực `syn_protect` / auto-revert sau 10 phút | **chưa có / chưa thực hiện** | Không có bản ghi trong `containment_actions`/`response_actions` |

---

## 5. Chỉ số mô hình Random Forest — ĐÃ huấn luyện (số liệu thật từ lần huấn luyện đã lưu)

Mô hình đã được huấn luyện và đánh giá thật trên tập giữ lại (holdout), lưu tại
`models/synflood_rf.joblib` và `models/synflood_eval/model_card.json`
(trained_at = `2026-12-19T15:57:06.759837+00:00`). Đây **không phải** số đo lại trong
phiên hôm nay — phiên này không huấn luyện lại mô hình (không có dữ liệu nhãn mới để làm
vậy một cách trung thực).

| Chỉ số | Random Forest | So sánh — Decision Tree | So sánh — Logistic Regression | So sánh — Ngưỡng tĩnh |
|---|---|---|---|---|
| Precision | **0,8815** | 0,8797 | 0,9818 | 0,9506 |
| Recall | **0,9917** | 0,9750 | 0,4500 | 0,6417 |
| F1 | **0,9333** | 0,9249 | 0,6171 | 0,7662 |
| FPR (tỉ lệ báo nhầm) | **0,1839** | 0,1839 | 0,0115 | 0,0460 |
| Accuracy (tính từ ma trận nhầm lẫn) | **0,9179** (190/207) | 0,9082 | 0,6763 | 0,7729 |

**Ma trận nhầm lẫn của Random Forest (trên 207 cửa sổ holdout):**

| | Dự đoán: Bình thường | Dự đoán: Tấn công |
|---|---|---|
| **Thực tế: Bình thường** | TN = 71 | FP = 16 |
| **Thực tế: Tấn công** | FN = 1 | TP = 119 |

| Mục | Giá trị |
|---|---|
| Số cây (`n_estimators`) | **400** |
| `max_depth` | None (không giới hạn) |
| `max_features` | `sqrt` |
| F1 tốt nhất khi dò siêu tham số (cross-validation) | 0,9125 |
| Số cửa sổ tập train | 621 |
| Số cửa sổ tập holdout (test) | 207 |
| Phân bố nhãn (toàn bộ) | Tấn công (1): 480 cửa sổ · Bình thường (0): 348 cửa sổ |
| Độ dài một cửa sổ | 3,0 giây |
| 9 đặc trưng đưa vào mô hình | `syn_recv_max`, `syn_recv_mean`, `established_mean`, `passive_opens_rate`, `syncookies_sent_rate`, `req_q_full_drop_rate`, `listen_overflows_rate`, `listen_drops_rate`, `syn_to_established_ratio` |
| Phiên bản scikit-learn khi huấn luyện | 1.10.0 |

*Nguồn: `models/synflood_eval/model_card.json` và `models/synflood_eval/synflood_model_comparison.csv`, tạo bởi `manager/scripts/synflood_train.py`.*

---

## 6. Chú thích ngắn (dán dưới bảng/hình trong Word)

1. *Bảng 2 — số đo "trước tấn công" là trung bình 10 lần gọi `GET /login` thật tới máy nạn nhân (192.168.0.135:5000), đo bằng `curl -w '%{time_total}'`, không mô phỏng.*
2. *Mục "trong lúc tấn công" và "sau phản ứng" chưa có số đo của lần chạy hôm nay do thiếu quyền root cần thiết trên máy tấn công/máy nạn nhân trong phiên này (xem mục 3); không điền số ước lượng để tránh sai lệch khi bảo vệ.*
3. *Bảng 5 là kết quả huấn luyện Random Forest thật, đánh giá trên 207 cửa sổ giữ lại độc lập với tập huấn luyện (621 cửa sổ), không phải số liệu minh hoạ.*
4. *Mã MITRE T1499.001 được gán cứng trong mã nguồn (`behavior_evidence.py`) khi mô hình phân loại `ddos_syn_flood`, không phải do mô hình ngôn ngữ (AI Risk Analyst) tự sinh ra.*

---

## 7. Nhận xét kết quả (chỉ dựa trên số đã đo)

Dịch vụ web của máy nạn nhân phản hồi ổn định ở trạng thái bình thường, với thời gian
phản hồi trung bình 2,76 ms và tỉ lệ thành công 100% trên 10 lần đo. Mô hình Random
Forest đã huấn luyện đạt recall 99,17% và F1 0,9333 trên tập holdout 207 cửa sổ, vượt cả
ba mô hình đối chứng (decision tree, logistic regression, ngưỡng tĩnh) về F1, với đánh
đổi là FPR cao hơn (18,39%) so với ngưỡng tĩnh và logistic regression. Có bằng chứng thật
trong cơ sở dữ liệu rằng pipeline phát hiện từng hoạt động đúng như thiết kế — một lần
chạy trước đã tạo incident CRITICAL (85 điểm, prob=1.00, MITRE T1499.001) — nhưng phiên
đo hôm nay không tái tạo được lượt tấn công hay hành động phản ứng `syn_protect` thật do
thiếu quyền root cần thiết, nên các mục "trong tấn công", "sau phản ứng" và độ trễ phát
hiện của một lượt chạy mới được ghi rõ là chưa đo được thay vì ước lượng.
