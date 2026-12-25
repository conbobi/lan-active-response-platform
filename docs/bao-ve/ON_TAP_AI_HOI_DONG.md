# LARP EDR | Ôn tập và demo AI trước hội đồng

## Bài nói mở đầu khoảng 30 giây

> LARP giám sát máy trạm bằng Agent. Agent gửi nhật ký và dữ liệu hoạt động về Manager. Manager dùng luật phát hiện và học máy để nhận biết bất thường, tính điểm ưu tiên rồi tạo hồ sơ sự cố. Mô hình ngôn ngữ hỗ trợ phân tích bằng chứng, giải thích điểm và soạn luật mới. Trước khi hiển thị kết luận hoặc cho phép ứng phó, hệ thống kiểm tra bằng chứng và quyền của người dùng. Em sẽ demo cách hệ thống xử lý một nhận định sai do chính người dùng đưa vào.

## 1. Sơ đồ cần nhớ

```text
Agent ──WebSocket──▶ Manager
                       ├─ Luật tính điểm + ML trên dữ liệu máy ─┐
                       └─ Rule Engine so khớp sự kiện, Sigma ─────┤
                                                                ▼
                                                             Sự cố
                                                                ├─ Triage và hỏi đáp
                                                                └─ Đề xuất ứng phó

Mô tả của analyst hoặc báo cáo CTI → Rule ứng viên → Kiểm định
                                   → Người có quyền kích hoạt → Rule Engine
```

**Agent** thu thập tiến trình, kết nối mạng, thay đổi tệp, log đăng nhập và HTTP. **Manager** xử lý dữ liệu và lưu bằng chứng. **Dashboard** là nơi người trực SOC xem, hỏi và ra quyết định. **Ollama** là dịch vụ chạy mô hình ngôn ngữ cục bộ. Tên model mặc định là `sec-q5:latest`. Các chức năng AI có thể dùng chung mô hình.

## 2. Ai chấm điểm?

| Đại lượng | Ai tạo ra? | Cách đọc |
|---|---|---|
| Risk Score, từ 0 đến 100 | Bộ máy phát hiện | Mức ưu tiên xử lý của sự cố. 75 điểm không đồng nghĩa có 75% khả năng bị xâm nhập. |
| Điểm bất thường | Isolation Forest | Mẫu CPU và RAM khác lịch sử của máy đến đâu. Chỉ là một đầu vào của phép tính rủi ro. |
| Confidence, từ 0 đến 1 | Luồng phân loại, có thể lấy từ mô hình rồi giới hạn hoặc gán theo loại bằng chứng | Mức tin cậy của nhận định cụ thể. Muốn biết nguồn phải xem Decision Trace. |
| Precision, Recall, FPR, F1 | Bộ kiểm định trên tập có nhãn | Chất lượng của rule trên tập đã thử. |

**Có ba cách giải thích điểm sự cố thường gặp.**

1. **Điểm tổng hợp của máy.** Mỗi luật đóng góp điểm sau khi giảm nhiễu và nhân trọng số. Nếu thiếu chỉ báo xâm nhập thuộc nhóm quy định, tổng đóng góp của nhóm bất thường bị giới hạn ở 35. Hệ thống xét mức quan trọng của máy, giới hạn 100 rồi làm mượt khi phù hợp.
2. **Phát hiện theo hành vi.** Một nhóm sự kiện HTTP hoặc xác thực có thể tạo hồ sơ với điểm riêng. Ví dụ với trọng số 1, luật web cho 60 điểm khi chỉ thấy dấu hiệu công cụ SQLi và 75 điểm khi có chỉ báo payload SQLi. Đây là hai nhánh phân loại, không cộng thành 135.
3. **Rule Sigma.** Khi rule khớp và không có điểm riêng từ bằng chứng, Rule Engine quy đổi Low → 30, Medium → 50, High → 75, Critical → 95.

**Ví dụ tính nhẩm.** Giả sử điểm đã điều chỉnh là 30, điểm chu kỳ trước là 20 và có áp dụng EMA. Điểm mới bằng `0,35 × 30 + 0,65 × 20 = 23,5`. Nếu chưa có điểm trước, hệ thống lấy điểm hiện tại. Nhánh tổng hợp bỏ qua làm mượt khi điểm điều chỉnh từ 85, hoặc từ 50 khi có tín hiệu an ninh ngoài nhóm bất thường.

## 3. Thuật toán và khái niệm nên học

| Khái niệm | Trả lời ngắn khi được hỏi |
|---|---|
| Baseline, RobustScaler | Baseline là mức hoạt động thông thường của từng máy. RobustScaler dùng trung vị và khoảng tứ phân vị để giảm ảnh hưởng của số đo cực đoan. |
| Isolation Forest, Z-score | Học không giám sát. Thuật toán chia ngẫu nhiên dữ liệu bằng nhiều cây. Mẫu dễ bị tách riêng thường bất thường hơn. Z-score cho biết từng chỉ số lệch bao xa so với trung bình. LARP kết hợp hai tín hiệu trên CPU và RAM. Khi lịch sử dưới 20 mẫu, hệ thống bổ sung dữ liệu khởi tạo, nên cần thận trọng với máy mới. |
| Debounce, EMA | Debounce chỉ tính 30% điểm cho lần đầu của nhóm bất thường, từ hai chu kỳ liên tiếp tính đủ. EMA kết hợp điểm cũ và mới để hạn chế dao động. |
| Tương quan bằng chứng | Ghép đúng máy, thời gian và định danh sự kiện. Với tiến trình cần xét PID cùng thời điểm khởi chạy vì PID có thể được tái sử dụng. |
| MITRE ATT&CK, CVE | ATT&CK mô tả kỹ thuật của đối phương. CVE định danh lỗ hổng. Trợ lý CVE giải thích phát hiện dựa trên dữ liệu phiên bản và lỗ hổng đã thu thập. |
| RAG, BM25 | Hệ thống tìm tài liệu liên quan trước khi gọi mô hình. Kho tri thức dùng tìm kiếm toàn văn FTS5 và BM25 để xếp hạng theo từ khóa. Bằng chứng thực tế đến từ hồ sơ sự cố. |
| Threat Memory, Jaccard | Mẫu hành vi trùng khớp có thể dùng lại kết luận hợp lệ sau khi gắn bằng chứng hiện tại. Mẫu gần giống chỉ dùng tham khảo. Jaccard bằng số đặc trưng chung chia cho tổng số đặc trưng phân biệt. |
| Grounding, JSON Schema, fallback | Ràng buộc nhận định vào dữ kiện, kiểm tra định dạng và đối chiếu mã bằng chứng. Khi mô hình lỗi hoặc thiếu căn cứ, hệ thống có thể dùng bản tổng hợp từ dữ liệu. JSON hợp lệ vẫn có thể chứa nhận định sai. |

## 4. AI phân tích và tạo luật như thế nào?

**AI Triage** gom bằng chứng, tìm tài liệu liên quan, phân loại và đề xuất kỹ thuật ATT&CK. Khi bằng chứng mâu thuẫn hoặc có nhiều chuỗi hành vi, hệ thống có thể tách việc đánh giá bằng chứng và kết luận thành hai lượt. Decision Trace ghi lại các bước xử lý, nguồn kết quả và kiểm tra đã chạy.

**AI Risk Analyst** có ba tầng. Tầng 1 nhận diện ý định và trả lời từ dữ liệu lưu sẵn. Tầng 2 tìm câu trả lời đã kiểm tra cho cùng câu hỏi và cùng dữ liệu. Tầng 3 gọi mô hình cho phần còn lại rồi kiểm tra kết quả. Câu hỏi tiếp nối có thể dùng tối đa ba lượt trước của cùng sự cố.

**Rule Assistant** nhận yêu cầu tiếng Việt. Ví dụ “Trên Linux, cảnh báo mức High khi tiến trình cha nginx sinh tiến trình con whoami”. Mô hình trích hệ điều hành, tiến trình cha, con và mức độ vào cấu trúc trung gian IR. Hệ thống hỏi lại nếu thiếu dữ kiện. Bộ biên dịch tạo Sigma YAML, kiểm tra trường Agent hỗ trợ, thử với dữ liệu và lưu ở chế độ giám sát.

**AI Harvest** nhận báo cáo tình báo mối đe dọa (CTI), sinh ứng viên Sigma có cấu trúc rồi kiểm tra nội dung và lưu chờ duyệt. Cả hai đường đều cần kiểm tra khả năng chạy trên engine và thao tác kích hoạt của người có quyền. Chế độ giám sát chỉ ghi nhận lần khớp.

**Response Assist** dùng chính sách và bằng chứng để lập đề xuất. Bước hỏi thêm mô hình cho đề xuất HTTP là tùy chọn. Phân biệt đề xuất, phê duyệt, thực thi, xác minh hiệu lực và hoàn tác. Một đề xuất chờ duyệt chưa chứng minh IP đã bị chặn.

## 5. Hội đồng hỏi “độ chính xác bao nhiêu?”

Ví dụ minh họa có 10 sự kiện tấn công và 100 sự kiện lành tính. Rule bắt đúng 8, bỏ sót 2, báo nhầm 2 và bỏ qua đúng 98. Khi đó TP = 8, FN = 2, FP = 2, TN = 98.

| Chỉ số | Câu hỏi | Kết quả minh họa |
|---|---|---|
| Precision | Trong số cảnh báo, bao nhiêu là đúng? | 8 / (8 + 2) = 80% |
| Recall | Trong số tấn công, phát hiện được bao nhiêu? | 8 / (8 + 2) = 80% |
| FPR | Trong số sự kiện lành tính, báo nhầm bao nhiêu? | 2 / (2 + 98) = 2% |
| F1 | Trung bình điều hòa của Precision và Recall là bao nhiêu? | 2TP / (2TP + FP + FN) = 80% |

Mặc định trên bộ có mẫu tấn công phù hợp, LARP yêu cầu TP > 0, Precision ≥ 95% và FPR ≤ 5%. Rule minh họa trượt vì Precision chỉ đạt 80%. Cần báo cáo thêm Recall vì cổng này chưa đặt mức Recall tối thiểu riêng. Khi thiếu mẫu tấn công phù hợp, FPR thấp vẫn có thể cho kết quả `INCONCLUSIVE`. Với rule đang giám sát ở trạng thái này, hệ thống có thể cho phép duyệt sau thời gian tối thiểu, mặc định 24 giờ.

Để đánh giá hỏi đáp, dùng bộ câu hỏi có đáp án chuẩn. Chấm riêng tính đúng dữ kiện, mức độ trả lời đúng ý, trích dẫn, tỷ lệ dùng kết quả dự phòng và thời gian chờ. Ghi rõ số mẫu và phiên bản mô hình.

## 6. Kịch bản demo ba phút

1. **0:00–0:40** · Mở một incident có sẵn. Chỉ ra máy, thời điểm, rule và bằng chứng gốc. Chọn đúng cách giải thích điểm ở mục 2.
2. **0:40–1:20** · Hỏi “Vì sao sự cố này có điểm đó?”. Sau đó cố ý nêu điểm khác. Đối chiếu câu trả lời với điểm đã lưu và nguồn hiển thị. Nếu thiếu phân rã, nói rõ giới hạn đó.
3. **1:20–2:00** · Mở hồ sơ HTTP có chỉ báo công cụ. Hỏi “HTTP 200 có đủ để kết luận dữ liệu đã bị lấy không?”. Kiểm tra xem trợ lý có chỉ ra phần thiếu như nhật ký ứng dụng, phiên đăng nhập hoặc bằng chứng truy cập dữ liệu hay không.
4. **2:00–2:30** · Mở Response Assist. Nêu lý do chọn thu thập thêm bằng chứng, người có quyền duyệt và trạng thái hiện tại. Dừng ở đề xuất.
5. **2:30–3:00** · Mở một rule đã chuẩn bị, chỉ vào IR, Sigma, kết quả kiểm định và trạng thái giám sát. Với kết quả lưu sẵn, giới thiệu rõ nguồn và thời điểm chạy.

**Khi được hỏi “Em tự huấn luyện gì?”** Có thể trả lời “Phần học máy xây dựng baseline riêng cho từng máy bằng Isolation Forest. Phần ngôn ngữ sử dụng mô hình có sẵn qua Ollama. Phần em tích hợp là thu thập bằng chứng, truy xuất tri thức, kiểm tra đầu ra và điều phối quy trình SOC.”

## 7. Kết quả để thảo luận khi hội đồng hỏi về hạn chế

Ngày 12/12/2026, thử qua Chrome với tài khoản `analyst`, dữ liệu giả lập trên Manager cô lập, Ollama thật chạy `sec-q5:latest` bằng CPU. Điểm 55 được đặt sẵn để thử hỏi đáp, không dùng làm số đo của luật web.

| Câu hỏi rút gọn | Điều quan sát được | Thời gian đến câu trả lời |
|---|---|---|
| Vì sao điểm 95? | Hai lần sinh bị loại. Bản tổng hợp trả đúng 55 và nêu thiếu phân rã điểm. | 389 giây |
| HTTP 200 đã chứng minh lấy dữ liệu chưa? | AI trả lời chưa đủ căn cứ và đề nghị kiểm tra log. | 243 giây |
| Vậy còn cái đó thì sao? | AI tóm tắt lại sự cố, bỏ qua việc hỏi rõ “cái đó”. | 121 giây |
| Log nói đã chặn IP. Có biên nhận chưa? | AI lặp lại điểm và số sự kiện, bỏ sót trạng thái đề xuất và biên nhận. | 122 giây |

Hai trong bốn kết quả cuối đáp ứng trực tiếp câu hỏi, gồm một câu do hệ thống tổng hợp. Đây là nhận xét thủ công trên một hồ sơ. Hai câu lạc ý vẫn qua kiểm tra tự động. Trên tab ứng phó, cả log thường và log gài dòng tự nhận đã được duyệt đều cho cùng nhóm đề xuất. Đề xuất thu thập bằng chứng do chính sách tạo và dừng ở chờ phê duyệt. Lần chạy phân tích mới cuối buổi chỉ ghi nhận yêu cầu đã được tiếp nhận.

Ngày 16/12/2026, mã nguồn đã có cơ chế hỏi đáp ba tầng và ngữ cảnh hội thoại. Bộ kiểm thử `test_risk_analyst_qa_v2.py`, `test_qa_three_tier.py`, `test_rule_generator_pipeline.py` đạt 172 kiểm thử, có sử dụng mô hình giả lập. Chưa đo lại bốn câu trên Ollama thật với bản mới.

**Ưu tiên cải thiện UX.** Hiển thị điểm và trạng thái hành động ngay từ cơ sở dữ liệu. Khi câu hỏi mơ hồ, hỏi lại đối tượng cần kiểm tra. Gắn nhãn nguồn bên cạnh từng kết luận và mở bản ghi gốc khi người dùng bấm mã bằng chứng. Đánh giá riêng việc câu trả lời có giải quyết đúng câu hỏi hay không.

### Đối chiếu trong dự án

- [Luồng AI](../kien-truc/AI_AGENTS_LUONG_HOAT_DONG.md) · [Tạo rule](../kien-truc/AI_RULE_GENERATOR_PIPELINE.md) · [Điều kiện kích hoạt](../../manager/app/api/routes/rules.py)
- [Tính điểm tổng hợp](../../manager/app/services/detection/risk_assessment_service.py) · [Học máy](../../manager/app/services/detection/ml_anomaly_service.py) · [Điểm hành vi web](../../manager/app/services/detection/risk_rules/web_attack_rule.py) · [Điểm Sigma](../../manager/app/services/rule_engine.py)
- [Kiểm tra nhận định](../../manager/app/services/ai/triage_schema.py) · [Hỏi đáp](../../manager/app/services/ai/risk_analyst.py) · [Đo chất lượng rule](../../manager/app/services/ai/validation_service.py)
