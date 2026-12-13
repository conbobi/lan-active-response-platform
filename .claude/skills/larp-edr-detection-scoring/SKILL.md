---
name: "larp-edr-detection-scoring"
description: "Dùng khi sửa chấm điểm rủi ro, EMA, tạo sự cố, luật phát hiện, auth/SSH, FIM, YARA, CVE scan của LARP EDR."
---
 
# LARP EDR – phát hiện và chấm điểm
 
Đọc kèm skill `larp-edr-core`. Trước khi sửa, đọc code thật của `risk_assessment_service.py` và các luật hiện có; các con số dưới đây là thiết kế đang dùng, hãy đối chiếu với code.
 
## Chấm điểm
- Điểm mượt: `smoothed = 0.35 * raw + 0.65 * previous` (EMA, α = 0.35).
- Bỏ qua EMA (báo ngay) khi `raw >= 85` hoặc có tín hiệu bảo mật chắc chắn (IOC, tấn công đã xác nhận).
- Ngưỡng: tạo sự cố 50, mức cao 70, nghiêm trọng 85.
- Hệ số mức quan trọng của máy (nếu có): 0.7 / 1.0 / 1.25 / 1.5. Hệ số < 1 **không bao giờ** được hạ điểm IOC hoặc raw >= 85.
 
## Bài học đã trả giá – phải tuân thủ
1. **Không tạo sự cố ma từ điểm dư EMA.** Một chu kỳ chỉ được tạo sự cố mới khi chính chu kỳ đó có đóng góp thật: `raw_score > 0`, có luật khớp, hoặc có bằng chứng mới. Điểm mượt cao do dư của chu kỳ trước chỉ được làm giảm dần điểm của sự cố **đang mở**, không sinh sự cố mới. (Sự cố `inc_0e10214e2690`: raw 0, previous 85, smoothed 55.25 = 0.35·0 + 0.65·85 → sự cố rỗng, sai.)
2. **Brute force SSH thành công phải được phát hiện.** Agent phải báo cả dòng `Accepted password` / `Accepted publickey` (không chỉ `Failed password`). Quy tắc: nhiều lần thất bại từ cùng IP rồi một lần thành công trong cùng cửa sổ thời gian = `brute_force_success`, điểm cao ngay (bỏ qua EMA), kèm trường: IP nguồn, user, số lần thất bại, thời điểm thành công, phương thức.
3. Khi bằng chứng bị thiếu, **tìm xem mất ở Agent hay ở Manager** bằng truy vấn bảng `auth_events` trước khi sửa; đừng sửa mò.
4. Đếm theo **kịch bản**, không đếm theo dòng cảnh báo, khi đo TP/FP/FN.
 
## Khi thêm luật phát hiện
- Mỗi luật có: id, nguồn dữ liệu, điều kiện, cửa sổ thời gian, điểm đóng góp, ánh xạ MITRE, lời giải thích một câu dành cho analyst.
- Mỗi luật có ít nhất 1 test dương (tấn công mô phỏng) và 1 test âm (hoạt động bình thường cùng loại, ví dụ gõ sai mật khẩu 1-2 lần, quét lỗ hổng của admin).
- Không để luật khớp rồi mà sự cố không ghi `matched_rules` và bằng chứng gốc.
- Allowlist IP theo phạm vi từng luật, bắt buộc có lý do, có hạn dùng; IP trong Threat Intel không bao giờ được bỏ qua.
 
## Bằng chứng
- Mọi sự cố lưu bằng chứng có ID ổn định (HTTP / auth / process / network / file). Không gộp mất IP nguồn, user, thời gian.
- Telemetry thiếu thì ghi rõ UNKNOWN, không suy diễn.
 
## CVE scan
- Nguồn: OSV, NVD, CISA KEV; khớp có nhận biết backport (gói distro đã vá không báo sai). Mỗi kết quả ghi mức xác nhận (đã xác nhận / có thể / chưa rõ). Không khẳng định "bị khai thác" nếu chỉ là có CVE.
 
## Đánh giá
- Báo Precision, Recall, F1, tỷ lệ báo động giả, số báo động giả/24 giờ, MTTD, MTTR theo từng kịch bản. Công cụ nằm ngoài phạm vi (ví dụ OpenVAS với brute force) không tính là FN. So sánh với Suricata/Zeek/OpenVAS theo năng lực từng kịch bản, không xếp hạng chung.