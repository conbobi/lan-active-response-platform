---
name: "larp-edr-core"
description: "Dùng khi code, sửa, review hoặc test bất kỳ phần nào của LARP EDR (Agent, Manager, Dashboard, Docker). Kiến trúc, ranh giới an toàn, quy trình git/test."
---
 
# LARP EDR – nền tảng bắt buộc
 
LARP = LAN Active Response Platform: EDR dạng Agent–Manager cho mạng LAN công ty nhỏ không có SOC. Đây là đồ án tốt nghiệp, ưu tiên: đúng, giải thích được, demo được, không phô trương.
 
## Kiến trúc (không tự ý đổi)
- **Agent** (Python) chạy trên máy cần bảo vệ. Chỉ kết nối RA Manager qua WebSocket `/ws/agent`. Không bao giờ nói chuyện trực tiếp với Dashboard.
- **Manager** (FastAPI, PostgreSQL 16, Docker Compose). Nhận telemetry, chấm điểm rủi ro, tạo sự cố, ra lệnh phản ứng. Cổng host 8005 ánh xạ vào cổng 8000 của container manager.
- **Dashboard** (React 19, Vite, Nginx) nhận dữ liệu qua `/ws/dashboard` và REST `/api/v1/...`.
- Loại tin Agent gửi: HEARTBEAT, PROCESS_LIST, TELEMETRY_RISK, FLOW_STATS, FIM_ALERT, AUTH_EVENT, WEB_ACCESS_LOG, YARA_SCAN_ALERT. Manager gửi COMMAND, Agent trả COMMAND_ACK.
- Trạng thái lệnh: PENDING → SENT → SUCCESS / FAILED / TIMEOUT.
- Chế độ phản ứng: Monitor Only / Semi-Auto (mặc định) / Full Auto. Máy quan trọng vẫn cần duyệt dù Full Auto.
- AI: dữ liệu sự cố chỉ đi qua mô hình cục bộ (Ollama, CPU) — `AI_ANALYST_FORCE_LOCAL` mặc định là cục bộ. Chỉ trợ lý tra cứu CVE (Agent A) dùng mô hình đám mây và chỉ gửi câu hỏi cùng dữ liệu CVE công khai.
- Có máy dự phòng trên AWS (PostgreSQL bản sao, Manager tắt sẵn): xem `docs/van-hanh/MANAGER_DU_PHONG.md` và `CLAUDE.md`.
 
## Quy tắc an toàn (vi phạm là lỗi nghiêm trọng)
1. **Không đọc, in, log hay commit `.env`** hoặc bất kỳ secret nào (mật khẩu, token, JWT key). Cần biết biến nào tồn tại thì đọc `.env.example`. Biến mới thì thêm vào `.env.example` và `docker-compose`, kèm mô tả.
2. **Git theo lời người dùng trong phiên hiện tại.** Từ 12/2026 người dùng làm thẳng trên `main`: mỗi phần một commit, gắn tag trước khi sửa lớn, test đạt mới push. Khởi động lại là `docker compose down` rồi `up -d`; **không bao giờ `down -v`**, không xóa hay truncate `larpdb`.
3. Chỉ `git add` đúng tệp của mình (có thể có phiên khác đang `git add -A` trên `main`); commit nhỏ, thông điệp rõ.
4. Thử tấn công chỉ trong lab của chính người dùng, mạng **172.16.212.0/24**, do người dùng tự bắn (kịch bản và địa chỉ máy: `docs/bao-ve/DEMO_HOI_DONG.md`). Không viết công cụ tấn công dùng được ngoài lab; không nhắm vào IP khác máy nạn nhân. Địa chỉ dùng để thử chặn: 203.0.113.0/24.
5. Lệnh phản ứng phải an toàn: `kill_process` phải kiểm lại **PID + thời điểm khởi tạo tiến trình** trước khi giết (tránh PID bị tái sử dụng); `block_ip` qua nftables, có cooldown, có rollback; không bao giờ chặn IP của Manager, gateway hay máy quản trị; không cho allowlist `0.0.0.0/0`.
6. Mọi thao tác phản ứng và thay đổi cấu hình phải ghi audit (ai, lúc nào, vì sao).
 
## Quy trình làm một thay đổi
1. Đọc code liên quan trước, tìm cái đã có rồi mới viết; không tạo bản trùng.
2. Nêu ngắn gọn kế hoạch + file sẽ đụng. Nếu thay đổi chạm `risk_assessment_service.py`, luật phát hiện hoặc schema DB thì nói rõ rủi ro.
3. Đổi schema DB bằng migration, không sửa tay; migration phải chạy lùi/tiến được và không mất dữ liệu.
4. Viết test cùng lúc với code. Chạy `pytest` toàn bộ và `npm run build` ở frontend. Biết trước: có một số test đã fail sẵn trên main (khoảng 18) và vài file test bị skip do lỗi import (ví dụ `topology_link`); **không được làm số fail tăng**, và báo rõ test nào fail là cũ, test nào là mới.
5. Báo cáo cuối: đã đổi gì, file nào, test trước/sau (số pass/fail/skip), việc chưa làm, rủi ro. Không tuyên bố "xong" khi chưa chạy test hoặc chưa kiểm bằng dữ liệu thật.
6. Với UI: nói rõ đã test bằng trình duyệt hay chỉ build.
 
## Phong cách
- Tiếng Việt cho giải thích, tên biến/hàm bằng tiếng Anh.
- Thông báo lỗi cho người dùng cuối (SOC analyst) phải dễ hiểu, không lộ stack trace.
- Nếu thiếu thông tin hoặc 2 cách hiểu đều hợp lý, hỏi một câu ngắn thay vì đoán.