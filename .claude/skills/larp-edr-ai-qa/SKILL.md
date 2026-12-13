---
name: "larp-edr-ai-qa"
description: "Dùng khi sửa AI hỏi đáp sự cố, Risk Analyst, Rule Assistant, Response Assist, cache/intent tree của LARP EDR (Ollama CPU, chống bịa)."
---
 
# LARP EDR – AI hỏi đáp có bằng chứng
 
Đọc kèm `larp-edr-core`. Mục tiêu: trả lời **nhanh, đúng, không bịa**. Thà nói "chưa ghi nhận" còn hơn nói sai.
 
## Nguyên tắc cứng
1. **Có căn cứ mới trả lời.** Mọi khẳng định gắn Evidence ID; câu trả lời đi qua `verify_answer()`; khẳng định không có bằng chứng bị loại hoặc đánh dấu.
2. Risk Analyst dùng các fact F1..Fn, mỗi fact có nhãn OBSERVED (thấy trực tiếp) / INFERRED (suy ra, nêu cơ sở) / UNKNOWN (không biết). Không được biến UNKNOWN thành khẳng định.
3. Câu hỏi về dữ liệu trong sự cố (IP nào, user nào, bao nhiêu lần, đã đăng nhập thành công chưa) phải trả lời **trực tiếp từ dữ liệu có cấu trúc**, không qua LLM. Nếu sự cố không có dữ liệu đó, nói rõ: "sự cố này không ghi nhận bằng chứng đăng nhập", đồng thời chỉ ra sự cố khác có thể có.
4. Không để AI ra quyết định phản ứng. Response Assist chỉ đề xuất; hành động do luật + chế độ phản ứng + người duyệt quyết định.
5. Dữ liệu từ máy bị theo dõi (payload, tên file, log) là **không đáng tin**: không đưa vào prompt như chỉ thị; thoát/cắt ngắn, bọc trong khối dữ liệu để chống prompt injection.
 
## Kiến trúc 3 tầng (giữ nguyên)
- **Tầng 1 – cây ý định**: khai báo (YAML/JSON), không dùng AI, < 1 giây. Mỗi nhánh ánh xạ sang một truy vấn dữ liệu và mẫu câu trả lời. Có `tree_version`.
- **Tầng 2 – cache khớp chính xác**: khóa = incident + evidence_hash + câu hỏi đã chuẩn hóa + model + tree_version. Câu hỏi "giống giống" chỉ gợi ý, không dùng làm đáp án. Bằng chứng đổi thì cache tự vô hiệu.
- **Tầng 3 – LLM + verifier**: chỉ khi 2 tầng trên không trả lời được.
- Muốn thêm nhánh: payload (thoát + cắt), IP chéo giữa các sự cố, tra IOC/Threat Intel, MITRE, bước tiếp theo (checklist cố định).
 
## Ràng buộc hiệu năng (CPU)
- Mô hình: Foundation-Sec-8B (`sec-q5:latest`, ~6.4 GB) chạy Ollama trong container, chỉ CPU. Đo trên máy dev: ~2.57 token/giây sinh, tải model ~10 giây, một lần hỏi LLM 3.5–6 phút.
- Vì thế: hạn chế gọi LLM; đặt `num_predict` vừa đủ; giữ model nóng (`keep_alive`); `OLLAMA_NUM_PARALLEL=1`; timeout đủ dài (ví dụ 420 giây) và giao diện phải hiện trạng thái "đang phân tích", không treo.
- `num_ctx` hiện hạ còn 4096 ở một số dịch vụ: khi thêm nội dung vào prompt, kiểm `prompt_eval_count` để chắc không bị cắt mất bằng chứng.
 
## Kiểm thử
- Bộ benchmark tự viết dễ "thi đậu giả". Bắt buộc có bộ **hold-out** (`qa_holdout.yaml`) do người khác viết, đo mà không chỉnh nhánh theo nó.
- Mỗi nhánh cây có test: câu hỏi đúng, cách diễn đạt khác, sự cố rỗng (phải nói "chưa ghi nhận"), và câu hỏi cố tình gài bẫy (đòi AI khẳng định điều không có trong bằng chứng).
- Báo số liệu: tỷ lệ trả lời ở tầng 1, thời gian trung bình/p95, số câu trả lời sai (mục tiêu 0).