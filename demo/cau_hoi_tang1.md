# Câu hỏi AI Risk Analyst trả lời ở TẦNG 1 (tức thì, không gọi mô hình)

Danh sách câu hỏi nên hỏi khi demo cho từng màn. Mọi câu dưới đây được **cây ý định Tầng 1**
trả lời thẳng từ bằng chứng của chính sự cố (không gọi Ollama), đo trên sự cố thật đều **< 0,3 giây**.
Số liệu trong câu trả lời lấy từ bằng chứng của sự cố đang mở — không bịa; trường nào không có thì bỏ qua.

> Quy ước: nguồn trả lời = `DETERMINISTIC`, `fallback_reason = fast_path`, `tier = 1`.
> Nếu một câu hiện `tier = 3` / "đang phân tích" là nó đã rơi xuống mô hình (chậm trên CPU) — xem mục "Tránh hỏi".

---

## Màn 1 — Quét cổng (network_service_scanning)
| Câu hỏi | Node Tầng 1 | Trả lời gồm |
|---|---|---|
| quét cổng này từ IP nào, chạm vào bao nhiêu cổng, những cổng nào mở? | source_ips + network + scan | IP nguồn + kỹ thuật quét (SYN/FIN…) + số cổng + số lần dò |
| có HTTP request nào từ IP đó không, request vào những đường dẫn gì? | evidence.http | method/path, mã HTTP, số request, IP nguồn, User-Agent |
| đây là kiểu tấn công gì? (port scan, web recon, hay chỉ probe?) | attack_class.confirm | loại tấn công bằng chứng cho thấy + vân tay quét |
| **có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?** | **evidence.signals** | luật đã khớp + vân tay quét (cổng, kỹ thuật, nguồn) |

## Màn 2 — Dò mật khẩu (authentication_brute_force)
| Câu hỏi | Node Tầng 1 | Trả lời gồm |
|---|---|---|
| đăng nhập thất bại bao nhiêu lần, có lần nào thành công chưa? | auth.failure_count + auth.success_any | số lần thất bại/thành công, IP, tài khoản, thời gian, nghi brute force thành công |
| điểm 75 này từ đâu ra? | score.why + score.breakdown | phép tính điểm từng bước + luật đóng góp |
| **có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?** | **evidence.signals** | luật đã khớp + dòng xác thực (thất bại→thành công) |

## Màn 3 — Upload backdoor → reverse shell (Web Application Compromise)
| Câu hỏi | Node Tầng 1 | Trả lời gồm |
|---|---|---|
| backdoor.py được chạy từ tiến trình nào? | evidence.process | danh sách tiến trình cửa sổ sự cố (PID, cmdline, UID 0) + liên kết Process Tree |
| có kết nối ra ngoài (reverse shell) không, tới IP:cổng nào? | evidence.network | kết nối ra ngoài + tiến trình giữ socket (dấu hiệu reverse shell) |
| **có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?** | **evidence.signals** | luật đã khớp (upload/command_injection/web-spawns-shell) + chuỗi tiến trình + socket reverse shell |

## Màn 4 — SYN flood (ddos_syn_flood)
| Câu hỏi | Node Tầng 1 | Trả lời gồm |
|---|---|---|
| vì sao sự cố này là SYN flood, dựa trên đặc trưng nào? | attack_class.confirm + evidence.synflood_features | 9 đặc trưng cửa sổ + giá trị đo + xác suất Random Forest |
| điểm 85 này từ đâu ra, có bỏ qua EMA không? | score.why + score.breakdown | phép tính điểm + ghi chú bỏ qua EMA (CRITICAL) |
| **có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?** | **evidence.synflood_features** | 9 đặc trưng cửa sổ + xác suất Random Forest |

## Màn 5 — UnrealIRCd sinh shell (KB2)
| Câu hỏi | Node Tầng 1 | Trả lời gồm |
|---|---|---|
| tiến trình nào sinh ra shell, tiến trình cha là gì? | evidence.process | danh sách tiến trình + liên kết Process Tree (xem quan hệ cha→con) |
| có kết nối ra ngoài không, tới IP:cổng nào? | evidence.network | kết nối ra ngoài + tiến trình giữ socket |
| **có những dấu hiệu, đặc trưng nào cho thấy đây là tấn công?** | **evidence.signals** | luật đã khớp (shell-from-network-daemon) + chuỗi tiến trình |

## Màn 6 — Quét lỗ hổng CVE
Màn này **không tạo sự cố** nên **không hỏi AI Risk Analyst**. Kết quả CVE xem trực tiếp ở trang
**Threat Intelligence / CVE** (danh sách CVE + mức xác nhận đã-xác-nhận / có-thể / chưa-rõ, có backport-aware).

---

## Tránh hỏi khi demo (rơi xuống Tầng 3 — mô hình, chậm trên CPU)
Những mệnh đề này **không có handler Tầng 1** vì bằng chứng không lưu dữ liệu tương ứng (không bịa):

| Mệnh đề | Vì sao | Thay bằng |
|---|---|---|
| "SHA-256 của backdoor.py là gì?" | hash chỉ nằm trong chuỗi mô tả tab Bằng chứng (đã rút gọn), không phải trường riêng | xem tab **Bằng chứng** → chuỗi `sha256 …` |
| "SYN đến từ IP nào / một hay nhiều IP?" | telemetry SYN flood chỉ đo đặc trưng cửa sổ + `syn_volume`, không lưu IP nguồn (hping3 `--rand-source` giả nguồn) | nói miệng: nguồn giả ngẫu nhiên; xem `syn_volume` ở tab Phân tích AI |

> Hỏi nguyên câu có kèm các mệnh đề trên vẫn được: phần có bằng chứng trả lời ngay (Tầng 1),
> chỉ mệnh đề thiếu dữ liệu mới chờ mô hình. Để demo mượt, nên hỏi đúng các câu ở bảng Tầng 1.
