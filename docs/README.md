# Tài liệu LARP EDR — mục lục

Sắp xếp lại ngày 25/12/2026. Bốn thư mục theo mục đích đọc; mỗi tài liệu ghi ngày cập nhật gần nhất để biết còn
đúng tới đâu. Mã nguồn luôn là căn cứ cuối cùng.

## Tôi cần… thì đọc gì

| Việc | Tài liệu |
|---|---|
| Demo trước hội đồng | [bao-ve/DEMO_HOI_DONG.md](bao-ve/DEMO_HOI_DONG.md) |
| Ôn câu hỏi về AI | [bao-ve/ON_TAP_AI_HOI_DONG.md](bao-ve/ON_TAP_AI_HOI_DONG.md) |
| Máy chính hỏng, chuyển sang AWS | [van-hanh/MANAGER_DU_PHONG.md](van-hanh/MANAGER_DU_PHONG.md), mục 4 |
| Bật, tắt hai Manager chia tải; một Manager chết | [van-hanh/CHIA_TAI.md](van-hanh/CHIA_TAI.md) |
| Xem trên web máy nào là máy chính, Agent ở Manager nào, bản sao trễ bao nhiêu | [van-hanh/TRANG_MAY_CHU.md](van-hanh/TRANG_MAY_CHU.md) |
| Cho Agent trong LAN nối thẳng tới máy chủ, không vòng qua Cloudflare | [van-hanh/AGENT_LAN.md](van-hanh/AGENT_LAN.md) |
| Dùng bot Telegram | [van-hanh/TELEGRAM_BOT.md](van-hanh/TELEGRAM_BOT.md) |
| Hiểu các AI agent chạy thế nào | [kien-truc/AI_AGENTS_LUONG_HOAT_DONG.md](kien-truc/AI_AGENTS_LUONG_HOAT_DONG.md) |
| Số liệu trước/sau của hỏi–đáp | [bao-cao/qa-improvement.md](bao-cao/qa-improvement.md) |

## `van-hanh/` — hướng dẫn vận hành (giữ cho đúng với hệ thống đang chạy)

| Tài liệu | Nội dung | Cập nhật |
|---|---|---|
| [MANAGER_DU_PHONG.md](van-hanh/MANAGER_DU_PHONG.md) | Máy AWS dự phòng: sao chép PostgreSQL, chuyển máy, trả về, `/health`, cờ tự chạy lại khi không hỏi được máy AWS, kết quả nghiệm thu | 26/12/2026 |
| [CHIA_TAI.md](van-hanh/CHIA_TAI.md) | Hai Manager sau Nginx + worker trên máy chính: bật, tắt, xem Manager nào giữ Agent nào, giới hạn | 25/12/2026 |
| [NGHIEM_THU_CHIA_TAI.md](van-hanh/NGHIEM_THU_CHIA_TAI.md) | Nhật ký đo và nghiệm thu chia tải, từng lần đo một dòng | 25/12/2026 |
| [TRANG_MAY_CHU.md](van-hanh/TRANG_MAY_CHU.md) | Trang "Máy chủ và dự phòng" (chỉ để xem): cách đọc, API, nhật ký chuyển máy, kết quả nghiệm thu | 25/12/2026 |
| [AGENT_LAN.md](van-hanh/AGENT_LAN.md) | Cổng TLS nội bộ (container `frontend-lan`) cho Agent trong LAN: bật, tắt, chứng chỉ, xem đường đi, quay lui Agent | 26/12/2026 |
| [NGHIEM_THU_AGENT_LAN.md](van-hanh/NGHIEM_THU_AGENT_LAN.md) | Nhật ký đo Agent trong LAN, từng lần đo một dòng; việc còn lại khi máy AWS bật lại | 26/12/2026 |
| [CHAN_IP.md](van-hanh/CHAN_IP.md) | Chặn IP: luật nằm ở đâu, khi nào được gọi là "đã chặn", cờ tự áp lại sau khởi động lại, sự cố và nghiệm thu 26/12 | 26/12/2026 |
| [TELEGRAM_BOT.md](van-hanh/TELEGRAM_BOT.md) | Cảnh báo, nút Phân tích và Chặn IP, hỏi tự do | 26/12/2026 |
| [HUONG_DAN_SYN_PROTECT.md](van-hanh/HUONG_DAN_SYN_PROTECT.md) | Bật và kiểm tra chống SYN flood | 19/12/2026 |
| [HUONG_DAN_THU_DU_LIEU_SYN.md](van-hanh/HUONG_DAN_THU_DU_LIEU_SYN.md) | Thu dữ liệu SYN để huấn luyện mô hình học máy | 19/12/2026 |
| [tuan1-dung-lab.md](van-hanh/tuan1-dung-lab.md) | Dựng lab 3 máy cho thành viên nhóm | 09/12/2026 |

## `kien-truc/` — thiết kế và cơ chế

| Tài liệu | Nội dung | Cập nhật |
|---|---|---|
| [AI_AGENTS_LUONG_HOAT_DONG.md](kien-truc/AI_AGENTS_LUONG_HOAT_DONG.md) | Từng AI agent: việc, đường đi qua mã, lớp kiểm soát | 25/12/2026 (phần mô hình) |
| [AI_RULE_GENERATOR_PIPELINE.md](kien-truc/AI_RULE_GENERATOR_PIPELINE.md) | Mô tả bằng lời → luật Sigma, 4 lớp | 15/12/2026 |
| [AI_REASONING_ORCHESTRATOR.md](kien-truc/AI_REASONING_ORCHESTRATOR.md) | Vòng sinh–kiểm–sửa, Decision Trace | 30/11/2026 |
| [AI_PATTERN_CACHE_DESIGN.md](kien-truc/AI_PATTERN_CACHE_DESIGN.md) | Cache phân tích AI | 30/11/2026 |
| [KNOWLEDGE_ARCHITECTURE.md](kien-truc/KNOWLEDGE_ARCHITECTURE.md) | Knowledge Base cục bộ và nguồn | 30/11/2026 |
| [CVE_INTELLIGENCE.md](kien-truc/CVE_INTELLIGENCE.md) | Đối chiếu lỗ hổng, mức xác nhận | 30/11/2026 |
| [AGENT_CAPABILITIES.md](kien-truc/AGENT_CAPABILITIES.md) | Năng lực Agent, mô hình quyền | 30/11/2026 |
| [RESPONSE_POLICY.md](kien-truc/RESPONSE_POLICY.md) | Chính sách Response Assist, kèm phụ lục quyết định thiết kế cho SQL injection | 25/12/2026 (gộp phụ lục) |
| [CODE_MAP.md](kien-truc/CODE_MAP.md) | Bản đồ mã tại commit `1481484` — số dòng đã lệch, dùng tên hàm | 30/11/2026 |

## `bao-ve/` — tài liệu cho buổi bảo vệ

| Tài liệu | Nội dung | Cập nhật |
|---|---|---|
| [DEMO_HOI_DONG.md](bao-ve/DEMO_HOI_DONG.md) | Kịch bản demo hiện hành: nmap → brute → backdoor → reverse shell → SYN flood | 21/12/2026 |
| [ON_TAP_AI_HOI_DONG.md](bao-ve/ON_TAP_AI_HOI_DONG.md) | Bài nói 30 giây, sơ đồ, câu hỏi hay gặp | 18/12/2026 |
| [SOC_DEMO_RUNBOOK.md](bao-ve/SOC_DEMO_RUNBOOK.md) | Kịch bản demo Response Assist (bản cũ hơn; dùng khi cần đi sâu phần ứng phó) | 30/11/2026 |
| [slides/](bao-ve/slides/) | Slide bảo vệ (HTML, PDF) | — |
| [demo/](bao-ve/demo/), [images/](bao-ve/images/) | Minh họa cây tiến trình ngoại tuyến | — |
| `LARP_EDR_Co_so_ly_luan_va_co_che_van_hanh.docx` | Cơ sở lý luận | — |

## `bao-cao/` — báo cáo đo đạc và điều tra (ghi tại một thời điểm, không cập nhật lại)

| Tài liệu | Nội dung | Ngày |
|---|---|---|
| [qa-improvement.md](bao-cao/qa-improvement.md) + `qa-improvement-data/` | Hỏi–đáp trước và sau khi sửa, nguyên văn từng câu | 24/12/2026 |
| [ux-review.md](bao-cao/ux-review.md) | Rà soát trải nghiệm AI và giao diện | 24/12/2026 |
| [AI_AGENT_USER_ACCEPTANCE_AUDIT.md](bao-cao/AI_AGENT_USER_ACCEPTANCE_AUDIT.md) + `uat-evidence/` | Kiểm thử chấp nhận AI agent, kịch bản A–E | 27/11/2026 |
| [RESPONSE_ROOT_CAUSE.md](bao-cao/RESPONSE_ROOT_CAUSE.md) | Nguyên nhân gốc: đề xuất ứng phó AI không hoạt động | 26/11/2026 |
| [RESPONSE_AUTH_EXECUTION_LATENCY.md](bao-cao/RESPONSE_AUTH_EXECUTION_LATENCY.md) | Phiên Dashboard, thực thi HTTP, thời gian tạo đề xuất | 26/11/2026 |

## Thư mục khác

| Thư mục | Nội dung |
|---|---|
| `references/` | Bài báo tham khảo; `index.md` là danh mục, tệp PDF không đưa vào git |
| `graphify-out/` | Bản đồ mã do công cụ graphify sinh (`GRAPH_REPORT.md`, `graph.json`); thư mục `cache/` không đưa vào git |
| `paper-data/`, `screenshots_baocao/` và các tệp hội thảo | Tư liệu viết bài báo và cuốn báo cáo — chưa đưa vào git |

Ngoài `docs/`: [README.md](../README.md) giới thiệu dự án, [USER_GUIDE.md](../USER_GUIDE.md) hướng dẫn sử dụng
giao diện (viết 30/11/2026, chưa có các trang thêm sau đó), [CLAUDE.md](../CLAUDE.md) quy tắc làm việc trong repo.
