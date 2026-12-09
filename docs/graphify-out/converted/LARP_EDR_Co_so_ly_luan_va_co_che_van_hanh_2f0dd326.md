<!-- converted from LARP_EDR_Co_so_ly_luan_va_co_che_van_hanh.docx -->

Cơ sở lý luận và cơ chế vận hành của LARP EDR
LARP EDR là hệ thống giám sát, phát hiện và hỗ trợ ứng phó sự cố trên máy đầu cuối. Bài toán của đồ án là giúp người vận hành trả lời ba câu hỏi từ dữ liệu rời rạc: máy nào có biểu hiện bất thường, những bằng chứng nào liên quan với nhau và có thể can thiệp đến mức nào mà vẫn bảo toàn hoạt động quản trị.
## 1  Phạm vi và kiến trúc tổng thể
Đồ án tổ chức việc quan sát tại máy được bảo vệ và tập trung việc phân tích tại Manager. Ví dụ, Agent có thể ghi nhận một tiến trình shell và một kết nối đi ra. Manager cần xác định tiến trình có thực sự giữ socket đó, tiến trình cha là ai và quan sát còn mới hay không. Kết quả quyết định nội dung cảnh báo cũng như hành động mà SOC có thể xem xét.
| Thành phần | Đầu vào và trách nhiệm | Đầu ra |
| --- | --- | --- |
| Endpoint Agent | Đọc dữ liệu hệ điều hành, tiến trình, socket và nhật ký. Nhận lệnh thuộc danh mục hỗ trợ. | Telemetry, heartbeat, kết quả thực thi. |
| Manager và cơ sở dữ liệu | Tiếp nhận sự kiện qua WebSocket, chuẩn hóa, chạy luật, tính điểm và lưu quan hệ bằng chứng. | Risk Score, incident, lịch sử xử lý. |
| Agent A và Agent B | A hỗ trợ tạo luật từ mô tả. B kiểm định luật trên dữ liệu có nhãn bằng bộ so khớp dùng chung với runtime. | Luật ứng viên, chỉ số chất lượng và lý do đạt hoặc bị từ chối. |
| AI triage và SOC Dashboard | Tổng hợp bằng chứng của incident, hiển thị kết quả, nhận quyết định của người có quyền. | Bản phân tích, đề xuất, phê duyệt và nhật ký kiểm toán. |
## Luồng dữ liệu của một sự cố
Agent gửi sự kiện → Manager chuẩn hóa → bộ phát hiện khớp luật hoặc tương quan hành vi → Incident Service lưu sự cố cùng bằng chứng → AI hỗ trợ phân tích → SOC xem xét đề xuất → bộ thực thi và bộ xác minh ghi kết quả.
Đối chiếu mã nguồn  ·  agent/agent.py · manager/app/websocket/agent_ws.py · manager/app/services/incident/ · frontend/src/pages/

# 2  Cơ sở lý luận của phương pháp phát hiện
## Quan sát hành vi trên máy đầu cuối
EDR (Endpoint Detection and Response) khai thác những dấu vết mà máy đầu cuối có thể quan sát khi chương trình hoạt động. Tên tệp cho biết đối tượng được nhắc đến. Sự kiện thực thi bổ sung thông tin về chương trình đã chạy, thời điểm và tiến trình cha. Trong LARP, một tệp được tải lên chỉ chứng minh thao tác ghi nhận ở tầng ứng dụng. Để kết luận tệp đã chạy cần thêm bằng chứng tiến trình phù hợp.
## Luật phát hiện và phát hiện bất thường
Luật mô tả trước những đặc trưng có ý nghĩa an ninh. Chẳng hạn, quan hệ cha–con giữa dịch vụ web và shell thu hẹp tập tiến trình cần xem xét. Phát hiện bất thường giải quyết câu hỏi khác: mẫu hoạt động hiện tại lệch bao nhiêu so với đường cơ sở của máy? LARP có mô-đun dùng Isolation Forest để tìm điểm khác thường. Một tác vụ sao lưu hợp lệ cũng có thể làm tăng CPU hoặc lưu lượng, vì vậy hệ thống giảm đóng góp của tín hiệu tài nguyên ngắn hạn.
## Chuẩn hóa mô tả và diễn giải kỹ thuật
Sigma biểu diễn luật bằng YAML với nguồn nhật ký, điều kiện phát hiện và thông tin mô tả. Điều này cho phép người viết nêu trường cần so khớp trước khi xét cách một hệ thống cụ thể thực thi luật [1]. MITRE ATT&CK cung cấp từ vựng chung về chiến thuật và kỹ thuật đối phương [2]. Ví dụ, T1059.004 giúp phân loại việc sử dụng Unix shell. Việc gắn mã kỹ thuật vẫn cần bằng chứng hành vi tương ứng.
## Tương quan và chất lượng bằng chứng
Sự kiện gần nhau về thời gian có thể thuộc hai yêu cầu độc lập. LARP vì vậy sử dụng thêm định danh máy, request ID, quan hệ cha–con và danh tính phiên tiến trình. Với dữ liệu mạng, inode của socket và file descriptor giúp xác minh tiến trình đang giữ kết nối. Nếu nhiều tiến trình cùng giữ socket hoặc thiếu thời gian khởi chạy, kết luận về tác nhân phải phản ánh sự mơ hồ đó.
## Ứng phó có kiểm soát
NIST SP 800-61 Rev. 3 đặt phát hiện, ứng phó và phục hồi trong quản trị rủi ro an ninh mạng [3]. LARP vận dụng nguyên tắc này bằng cách lưu bằng chứng trước khi phản ứng, kiểm tra quyền và phạm vi, xác minh hiệu lực sau khi thực thi, đồng thời ghi nhận khả năng khôi phục của từng hành động.

# 3  Mô hình Agent và vận chuyển dữ liệu
Endpoint Agent là chương trình chạy nền trên máy được giám sát. Bản Linux dùng các tác vụ bất đồng bộ để việc đọc log, lấy mẫu tiến trình, nhận lệnh và gửi heartbeat có thể tiến hành theo các chu kỳ riêng. Bảng dưới mô tả vòng lặp Linux trong mã nguồn; dữ liệu thực nhận còn phụ thuộc quyền đọc, nguồn log và kết nối.
| Kênh quan sát | Cơ chế và ý nghĩa |
| --- | --- |
| Heartbeat | Khoảng 5 giây mỗi vòng. Agent gửi trạng thái máy và nhận thông tin lệnh chờ từ Manager. Heartbeat gần nhất giúp đánh giá khả năng kết nối. |
| Telemetry rủi ro | Khoảng 15 giây mỗi vòng. Gói TELEMETRY_RISK kết hợp chỉ số tài nguyên, mẫu tiến trình, kết nối và các tín hiệu hành vi để Manager đánh giá. |
| Tiến trình | Ảnh chụp PROCESS_LIST khoảng 20 giây mỗi vòng. Kênh PROCESS_EVENT bổ sung sự kiện tiến trình nếu nguồn thu khả dụng. Hai nguồn giúp giảm khoảng trống khi tiến trình tồn tại ngắn. |
| Mạng và tệp | Flow mô tả hai đầu kết nối, cổng, giao thức và lưu lượng. FIM theo dõi thay đổi tệp trong phạm vi cấu hình. YARA có thể đối chiếu nội dung với mẫu khi bộ quét được sử dụng. |
| Xác thực và HTTP | Agent đọc nhật ký được cấu hình, trích IP, thời điểm, kết quả và metadata yêu cầu. Cơ chế gửi lại đối với auth/web làm phát sinh khả năng nhận trùng; Manager dùng định danh sự kiện để xử lý. |
| Lệnh phản ứng | Handler cục bộ thực thi loại lệnh được hỗ trợ và trả kết quả gắn với command ID. Kênh quản trị mạng có xác thực, thời hạn lệnh và đường nhận snapshot phục vụ xác minh. |
## Agent có tự chấm điểm máy hay không
Agent Linux có thể đánh dấu một tiến trình là đáng chú ý để ưu tiên thu thập. Điểm rủi ro tổng hợp của máy được tính tại Manager. Nhờ cách phân công này, một thay đổi về trọng số hoặc ngưỡng ở Manager có thể áp dụng cho việc phân tích nhiều máy trong khi Agent tiếp tục cung cấp bằng chứng gốc.
Repository có thành phần Windows riêng. Các cơ chế Linux như đọc /proc, đối chiếu inode hay quản lý UFW phải được trình bày theo đúng nền tảng; năng lực của từng endpoint phụ thuộc phiên bản Agent và quyền đã cấp.
Đối chiếu mã nguồn  ·  agent/agent.py · agent/socket_telemetry.py · agent/auth_monitor.py · agent/web_log_monitor.py · windows_agent/

# 4  Khả năng thực thi luật và tương quan
## Sigma runtime
Manager chuẩn hóa dữ liệu thành các trường như Image, CommandLine, ParentImage và ParentCommandLine. Runtime hiện kiểm tra một khối selection với condition bằng selection. Các tiêu chí trên các trường khác nhau phải cùng khớp trên sự kiện đang xét. Bộ so khớp hỗ trợ các modifier như contains, startswith, endswith, in và biểu thức chính quy. Luật sử dụng trường hoặc modifier ngoài tập hỗ trợ có thể bị từ chối ngay ở bước kiểm tra tương thích.
Ví dụ, một luật tìm tiến trình cha là ứng dụng web, tiến trình con thuộc họ shell và dòng lệnh có dấu hiệu nối lệnh. Khi khớp, bằng chứng giải thích từng điều kiện bằng metadata của tiến trình. Riêng yêu cầu “sau một HTTP request đáng ngờ” cần dữ liệu HTTP và quan hệ tương quan bổ sung; điều kiện tiến trình đơn lẻ chưa xác định request nào gây ra việc thực thi.
## Các bộ phát hiện có nhiệm vụ khác nhau
| Bộ phát hiện | Câu hỏi nó trả lời |
| --- | --- |
| Sigma Rule Engine | Có sự kiện nào thỏa mẫu của luật đang hoạt động? Với luật ở chế độ monitoring, hệ thống có thể ghi nhận lượt khớp để đánh giá trước khi tạo incident vận hành. |
| Process Chain | Chuỗi tiến trình cha–con có phù hợp mẫu hành vi đã định nghĩa hay không? Ngữ cảnh của tiến trình cha giúp phân biệt cùng một chương trình con chạy từ dịch vụ web hoặc tác vụ quản trị. |
| Web Compromise Chain | Các bằng chứng xác thực, tải tệp, thực thi và kết nối ra ngoài có thuộc cùng một chuỗi trên máy chủ web? Khi bổ sung được giai đoạn mới, hệ thống có thể cập nhật incident hiện có. |
| Bộ phát hiện reverse shell | Shell có giữ socket TCP phù hợp không? Hướng kết nối, danh tính holder và liên kết với các descriptor chuẩn làm tăng sức nặng bằng chứng. IP hoặc cổng riêng lẻ không đủ để xác nhận. |
## Ví dụ về cơ chế chấm điểm của riêng chuỗi web
Trong web_compromise.py, shell bất thường do web sinh đóng góp 25 điểm; kết nối ra ngoài được quy thuộc cho cây tiến trình đóng góp 30. Nếu cả hai điều kiện thực thi và outbound đều được xác minh, quy tắc đặt mức CRITICAL với sàn 90. Vì vậy tổng trọng số ban đầu 55 có thể cho điểm chuỗi 90. Đây là điểm của incident chuỗi, độc lập với phép làm mượt điểm telemetry của máy.
Đối chiếu mã nguồn  ·  manager/app/services/rule_engine.py · services/detection/sigma_runtime.py · web_compromise.py · network_shell.py

# 5  Cơ chế chấm điểm rủi ro tại Manager
RiskAssessmentService lấy các luật đang bật trong RiskRuleRegistry. Mỗi luật đánh giá mẫu telemetry và trả điểm cùng lý do. Manager lưu đóng góp theo rule_id trong factors, cho phép truy ngược vì sao điểm thay đổi giữa hai lần quan sát.
## Từ đóng góp từng luật đến điểm thô
Gọi sᵢ là điểm luật i trả về, wᵢ là trọng số cấu hình và dᵢ là hệ số giảm nhiễu. Đóng góp sơ bộ là cᵢ = max(0, sᵢ × dᵢ × wᵢ). Với nhóm bất thường được khai báo, lần khớp đầu trong chuỗi liên tiếp dùng dᵢ = 0,3; từ lần thứ hai dùng 1. Các luật khác dùng 1. Sau đó Manager áp giới hạn riêng, chẳng hạn c2_communication đóng góp tối đa 20 điểm.
Khi chưa có luật thuộc nhóm IOC quy định trong mã kích hoạt, phần bất thường tài nguyên và ML được cộng tối đa 35 điểm; các đóng góp khác vẫn được tính. Khi có IOC phù hợp, hệ thống cộng các đóng góp sau giới hạn riêng. Điểm thô cuối cùng không vượt quá 100. Danh sách IOC ở đây là một nhóm luật cụ thể của dự án.
## Làm mượt và ngoại lệ
Sₜ = 0,35 × Rₜ + 0,65 × Sₜ₋₁, trong đó Rₜ là điểm thô hiện tại và Sₜ₋₁ là điểm đã làm mượt trước đó. Mẫu đầu dùng trực tiếp điểm thô. Manager bỏ qua EMA khi Rₜ ≥ 85 hoặc khi có tín hiệu an ninh ngoài nhóm bất thường và Rₜ ≥ 50. Quy tắc này giữ phản ứng nhanh với tín hiệu mạnh.
Ví dụ minh họa: giả sử một luật bất thường trả 30 điểm ở hai chu kỳ liên tiếp, trọng số bằng 1, điểm trước đó bằng 10 và không có luật khác. Chu kỳ đầu có R = 30 × 0,3 = 9, nên S = 9,65. Chu kỳ hai có R = 30, nên S = 16,77. Một lần tăng tải ngắn vì thế ít tác động hơn một tình trạng lặp lại.
## Từ điểm sang quyết định
Các giá trị mặc định của SettingService là 50 cho cảnh báo và ngưỡng tạo incident, 70 cho cảnh báo kèm lựa chọn phản ứng, 85 cho mức có tên auto_isolate. Cấu hình lưu trong DB có thể thay đổi các ngưỡng này. Trong đường process_risk, lời gọi Policy Engine dùng dry_run=True. Việc đạt ngưỡng mô tả mức xử lý đề xuất; muốn xác nhận máy đã bị cô lập phải xem action và bằng chứng thực thi.
Điểm 0–100 thể hiện mức ưu tiên theo bộ luật. AI confidence mô tả mức chắc chắn của nhận định AI. Precision và recall lại là chỉ số thống kê của luật trên tập có nhãn. Ba đại lượng này trả lời ba câu hỏi khác nhau.
Đối chiếu mã nguồn  ·  manager/app/services/detection/risk_assessment_service.py · risk_rules/registry.py · manager/app/services/common/setting_service.py

# 6  Agent A và Agent B trong vòng đời luật
## Tạo luật từ yêu cầu của quản trị viên
LARP cung cấp hai đường tạo luật. Ở AI Harvest từ báo cáo tình báo mối đe dọa (CTI), Agent A gọi Ollama để sinh ứng viên rồi kiểm tra cấu trúc, nền tảng, trường dữ liệu và khả năng chạy. Ở Rule Assistant, mô hình trích ý định từ lời người dùng. Backend giữ những giá trị có căn cứ, hỏi lại khi thiếu thông tin, sau đó dùng trình biên dịch xác định để sinh YAML. Hội thoại lưu người sở hữu, trạng thái và phiên bản để tiếp tục sau khi tải lại Dashboard.
Ví dụ, yêu cầu “phát hiện máy chủ web Linux sinh shell sau HTTP đáng ngờ” xác định được nền tảng và loại tiến trình con. Nếu chưa biết web server thực tế chạy dưới tiến trình nào, trợ lý có thể hỏi tên ứng dụng cha. Người dùng xác nhận phạm vi trước khi lưu luật. Việc tạo ứng viên, ghi nhận khớp trong chế độ monitoring và kích hoạt là các quyết định riêng.
## Kiểm định lịch sử bằng cùng bộ so khớp
Agent B chọn dữ liệu theo nền tảng và hành vi, chạy cùng matcher với runtime rồi đối chiếu từng kết quả với nhãn độc lập. TP là mẫu tấn công khớp đúng, FP là mẫu lành bị báo nhầm, FN là mẫu tấn công bị bỏ sót, TN là mẫu lành được bỏ qua đúng. Khi thiếu lớp mẫu cần thiết, kết luận phải ghi rõ giới hạn.
Precision = TP/(TP+FP); Recall = TP/(TP+FN); FPR = FP/(FP+TN); F1 = 2TP/(2TP+FP+FN). Trong đợt nghiệm thu được lưu, điều kiện đạt gồm TP > 0, precision ≥ 95% và FPR ≤ 5%.
| Luật trong nghiệm thu | TP | FP | FN | TN | Precision | FPR |
| --- | --- | --- | --- | --- | --- | --- |
| C1 · Web app sinh shell | 9 | 3 | 0 | 33 | 75% | 8,33% |
| C2 · Bổ sung điều kiện nối lệnh | 9 | 0 | 0 | 36 | 100% | 0% |
Cả hai luật tìm đủ 9 mẫu tấn công. Điểm khác biệt nằm ở ba trường hợp /ping hợp lệ cũng dùng shell. C1 báo cả ba nên bị từ chối. C2 loại được ba mẫu đó và đạt trên 45 bản ghi Linux của bài thử. Kết quả này minh họa giá trị của mẫu lành gần giống tấn công; chưa đủ để suy rộng tỷ lệ phát hiện cho hệ thống thực tế.
Đối chiếu mã nguồn  ·  manager/app/services/ai/harvest_service.py · rule_assistant.py · validation_service.py · docs/uat-evidence/agent_b_result.json

# 7  Điều tra bằng AI và ứng phó sự cố
## AI triage và bộ nhớ tri thức
Manager tạo một biểu diễn thu gọn của incident gồm các sự kiện, thực thể và tham chiếu bằng chứng. Ollama nhận ngữ cảnh này để đưa ra bản phân tích có cấu trúc. Bộ kiểm tra đối chiếu evidence ID và các kỹ thuật được phép với dữ liệu đầu vào. Khi suy luận không trả kết quả hợp lệ hoặc vượt ngân sách, hệ thống có đường phân tích dự phòng theo luật. SOC cần đọc nguồn của kết quả cùng với nhận định.
Threat Memory tạo dấu vân tay từ các đặc trưng hành vi đã chuẩn hóa, như nền tảng, phiên bản luật, vai trò bằng chứng và các giai đoạn quan sát được. Với mẫu trùng đủ điều kiện, Manager có thể dùng lại mẫu phân tích và gắn lại bằng chứng của incident mới. Với mẫu chỉ tương tự, Manager dùng độ giống Jaccard, tức kích thước phần giao chia phần hợp của hai tập đặc trưng, để chọn trường hợp tham khảo. TTL, phiên bản mô hình, prompt và quyết định thu hồi của SOC ảnh hưởng đến khả năng dùng lại.
## Từ đề xuất đến hiệu lực thực tế
| Chức năng | Điều kiện và kết quả có thể kiểm tra |
| --- | --- |
| Điều tra trên Dashboard | SOC xem timeline, tiến trình cha–con, kết nối mạng, ghi chú, AI Analysis và trạng thái incident. Thời điểm quan sát giúp phân biệt hoạt động hiện tại với bằng chứng lịch sử. |
| Thu thập và theo dõi | Manager có thể đề xuất lấy thêm bản ghi hoặc yêu cầu Agent gửi snapshot mới. Việc thiếu PID hoặc thiếu flow được ghi nhận như một khoảng trống điều tra. |
| Can thiệp có phạm vi | Policy đối chiếu vai trò, Agent, bằng chứng và executor khả dụng. Chặn IP, giới hạn tần suất, thu hồi phiên, kết thúc tiến trình hoặc cô lập host có điều kiện và mức ảnh hưởng riêng. |
| Xác minh và phục hồi | Command ID liên kết việc gửi lệnh với kết quả. Ví dụ, adapter Flask lab đối chiếu HTTP 403 khi chặn và 429 khi giới hạn tần suất. Lease tạm thời có thể hết hạn hoặc được thu hồi. Kết thúc tiến trình đã thoát không có thao tác hoàn tác tương đương. |
Ví dụ, một POST /login mang User-Agent tự khai là sqlmap và nhận HTTP 200 chứng minh server đã trả lời yêu cầu đó. Nếu chưa có chỉ báo payload, kết quả xác thực, tiến trình hoặc socket liên quan, SOC có cơ sở để điều tra công cụ tự động; chưa đủ căn cứ kết luận đăng nhập trái phép hay chặn IP tự động.
Đối chiếu mã nguồn  ·  manager/app/services/ai/ai_triage_service.py · alert_context_projector.py · threat_memory.py · manager/app/services/response/

# 8  Chức năng vận hành và phạm vi đánh giá
| Nhóm chức năng | Người vận hành sử dụng để làm gì |
| --- | --- |
| Quản lý tài sản và nhóm Agent | Theo dõi Agent kết nối, tình trạng tài nguyên và phạm vi các máy cần điều tra. Nhóm và phạm vi Agent hỗ trợ quản trị nhiều endpoint. |
| Network và Firewall | Xem snapshot mạng, cổng lắng nghe, kết nối, tuyến và trạng thái tường lửa theo năng lực Agent. Thay đổi mạng cần bảo vệ đường điều khiển và đường phục hồi. |
| Detection Rules và AI SOC Studio | Quản lý luật phát hiện, luật chuỗi tiến trình, YARA, phiên bản luật, kết quả Agent B và quyết định kích hoạt. |
| Alerts và Incidents | Xem sự kiện gốc, lọc danh sách, mở hồ sơ theo máy, theo dõi bằng chứng, phân công, ghi chú và cập nhật trạng thái xử lý. |
| Điều tra mạng và tiến trình | Kiểm tra quan hệ giữa dịch vụ cha, tiến trình con và socket. Đối chiếu danh tính tiến trình theo PID kèm thời điểm khởi chạy để giảm nguy cơ nhầm khi PID tái sử dụng. |
| Response và kiểm toán | Theo dõi hành động được đề xuất, người phê duyệt, thời điểm gửi, trạng thái xác minh và kết quả rollback theo từng loại hành động. |
| Quản trị truy cập và cấu hình | Phân quyền theo vai trò và phạm vi Agent, điều chỉnh ngưỡng, whitelist và chính sách. Danh tính người vận hành phục vụ truy vết các thao tác quản trị. |
## Phạm vi kết luận của đồ án
Kết quả C1/C2 ở phần 6 được trích từ lần nghiệm thu đã lưu trong repository. Hiệu quả ngoài tập đó còn phụ thuộc ứng dụng, nền tảng, chất lượng log và tỷ lệ hành vi lành. Đối với triển khai mới, cần phân biệt ba mức: có mã xử lý, đã kiểm thử trong môi trường cô lập, và đã xác minh trên endpoint thực tế.
## Tài liệu tham khảo và căn cứ triển khai
[1] SigmaHQ. Sigma Rules. https://sigmahq.io/docs/basics/rules.html
[2] MITRE. MITRE ATT&CK. https://attack.mitre.org/
[3] NIST. SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management, 2025. https://doi.org/10.6028/NIST.SP.800-61r3
[4] LARP EDR. Mã nguồn đối chiếu tại commit 8c5ecdd. Báo cáo kiểm thử và bằng chứng lưu tại docs/AI_AGENT_USER_ACCEPTANCE_AUDIT.md và docs/uat-evidence/.