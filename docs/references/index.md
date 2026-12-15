# Tài liệu tham khảo — LARP EDR

Tổng hợp ngày 15/12/2026. Mỗi mục ghi rõ nguồn gốc và độ tin cậy. Nguồn arXiv chưa phản biện thì ghi 'preprint'; khi ghi chú arXiv cho biết đã được chấp nhận ở hội nghị thì ghi hội nghị đó (nên kiểm tra lại bản chính thức trước khi trích dẫn).

Ký hiệu ⭐ = nên đọc trước (độ khớp cao với LARP).

# 01 - Sinh rule phát hiện bằng AI

## ⭐ From Threat Intelligence to Detection: Knowledge-driven Enrichment and Template-based Rule Grounding for Automated Sigma Rule Generation
- Tác giả, năm: Sepehr Ghaffarzadegan và cộng sự, 2026
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint (đang phản biện)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2608.19011
- File đã tải: references/01_ai_rule_generation/2026_ghaffarzadegan_sigma_template_grounding.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Sinh Sigma rule từ CTI bằng cách làm giàu tri thức rồi neo vào template rule. Rất gần thiết kế Rule Assistant của LARP: LLM chỉ điền ý định, bộ biên dịch cố định viết Sigma.

## ⭐ Sigma-Hunter: A Domain-Specific Language Model for Threat Hunting and Detection Engineering
- Tác giả, năm: Kemal Davaslioglu và cộng sự, 2026
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2610.09007
- File đã tải: references/01_ai_rule_generation/2026_davaslioglu_sigma_hunter.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Mô hình chuyên biệt cho Sigma; liệt kê đúng các lỗi LARP chặn (YAML sai, log source sai, field không tồn tại, logic quá rộng). Dùng để lập luận vì sao cần validator.

## ⭐ From Attack Simulation to SIEM Rule: Deterministic Detection-as-Code Synthesis with Probe-Level Traceability
- Tác giả, năm: Alexandre Cristovão Maiorano, 2026
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2606.05252
- File đã tải: references/01_ai_rule_generation/2026_maiorano_attack_sim_to_siem_rule.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Sinh rule SIEM xác định (deterministic) từ kết quả mô phỏng tấn công, có truy vết tới từng probe. Đối chiếu với cách LARP chạy thử rule trên dữ liệu có nhãn và 24h dữ liệu thật.

## RulePilot: An LLM-Powered Agent for Security Rule Generation
- Tác giả, năm: Hongtai Wang và cộng sự, 2025
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: hội nghị có phản biện (ICSE 2026, theo ghi chú arXiv)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2511.12224
- File đã tải: references/01_ai_rule_generation/2025_wang_rulepilot.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Agent LLM sinh rule phát hiện; nguồn có phản biện để trích dẫn cho phần AI Harvest / Rule Assistant.

## Studying Detection Rule Generation as a Unified Task
- Tác giả, năm: Cheng Meng và cộng sự, 2026
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2604.11078
- File đã tải: references/01_ai_rule_generation/2026_meng_rule_generation_unified.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Xem sinh rule là một bài toán chung cho nhiều hệ thống; hữu ích cho phần đánh giá chất lượng rule sinh ra.

## LLMCloudHunter: Harnessing LLMs for Automated Extraction of Detection Rules from Cloud-Based CTI
- Tác giả, năm: Yuval Schwartz và cộng sự, 2024
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2407.05194
- File đã tải: references/01_ai_rule_generation/2024_schwartz_llmcloudhunter.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Trích rule phát hiện (Sigma) từ báo cáo CTI bằng LLM; tham chiếu cho luồng nhập CTI của AI Harvest.

## Rule-ATT&CK Mapper (RAM): Mapping SIEM Rules to TTPs Using LLMs
- Tác giả, năm: Prasanna N. Wudali và cộng sự, 2025
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2502.02337
- File đã tải: references/01_ai_rule_generation/2025_wudali_rule_attack_mapper.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Ánh xạ rule SIEM sang kỹ thuật MITRE ATT&CK bằng LLM; liên quan việc gán MITRE cho rule trong LARP.

## ⭐ Evaluating LLM Generated Detection Rules in Cybersecurity
- Tác giả, năm: Anna Bertiger và cộng sự, 2025
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: hội nghị có phản biện (CAMLIS 2025, theo ghi chú arXiv)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2509.16749
- File đã tải: references/01_ai_rule_generation/2025_bertiger_eval_llm_detection_rules.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Khung đánh giá rule do LLM sinh bằng tập holdout so với rule do người viết; dùng trực tiếp cho phương pháp đánh giá Rule Assistant. (Trùng nội dung với file có sẵn 2509.16749v1.pdf.)

## ⭐ From Texts to Rules: Generating Sigma Rules with Large Language Models from Cyber Threat Reports
- Tác giả, năm: Yongxin Cai và cộng sự, 2026
- Nhóm liên quan: 01 - Sinh rule phát hiện bằng AI
- Nguồn: hội nghị có phản biện (USENIX Security 2026, bản prepublication)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: (tài liệu có sẵn, không rõ link gốc; tra tại usenix.org/conference/usenixsecurity26)
- File đã tải: references/sec26_prepub_cai.pdf (có sẵn, giữ nguyên vị trí)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Sinh Sigma rule từ báo cáo CTI bằng LLM, có phản biện ở hội nghị hàng đầu; nguồn chính để trích dẫn cho Rule Assistant.

# 02 - Kiến trúc EDR / HIDS

## ⭐ Are we there yet? An Industrial Viewpoint on Provenance-based Endpoint Detection and Response Tools
- Tác giả, năm: Feng Dong và cộng sự, 2023
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: hội nghị có phản biện (ACM CCS 2023)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2307.08349
- File đã tải: references/02_edr_architecture/2023_dong_provenance_edr_industry.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Góc nhìn công nghiệp về EDR dựa trên provenance: cái gì doanh nghiệp thật sự cần. Dùng cho phần tổng quan và giới hạn của LARP.

## ⭐ Decoding the MITRE Engenuity ATT&CK Enterprise Evaluation: An Analysis of EDR Performance in Real-World Environments
- Tác giả, năm: Xiangmin Shen và cộng sự, 2024
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: hội nghị có phản biện (AsiaCCS 2024)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2401.15878
- File đã tải: references/02_edr_architecture/2024_shen_mitre_edr_evaluation.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Phân tích kết quả MITRE Engenuity ATT&CK Evaluation cho các EDR thương mại; cách đo khả năng phát hiện theo kỹ thuật.

## A Case for Network-wide Orchestration of Host-based Intrusion Detection and Response
- Tác giả, năm: Mark Timmons và cộng sự, 2025
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2504.06241
- File đã tải: references/02_edr_architecture/2025_timmons_hids_orchestration.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Điều phối HIDS tập trung để tương quan cảnh báo và phản ứng toàn mạng; gần mô hình Agent-Manager của LARP.

## Real-time malware process detection and automated process killing
- Tác giả, năm: Matilda Rhode và cộng sự, 2019
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/1902.02598
- File đã tải: references/02_edr_architecture/2019_rhode_process_detection_killing.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Phát hiện tiến trình độc hại thời gian thực và tự động dừng tiến trình; đối chiếu với kill_process có kiểm tra PID + thời điểm khởi tạo của LARP.

## ⭐ SafeGuard: A Lightweight Client-Server Architecture for Real-Time Endpoint Threat Detection and Response
- Tác giả, năm: Gideon Francis Oghie và cộng sự, 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2607.10027
- File đã tải: references/02_edr_architecture/2026_oghie_safeguard_client_server_edr.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Kiến trúc EDR client-server nhẹ cho tổ chức nhỏ; cùng đối tượng với LARP (SME không có SOC), tiện để so sánh thiết kế.

## ADR: An Agentic Detection System for Enterprise Agentic AI Security
- Tác giả, năm: Chenning Li và cộng sự, 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: hội nghị có phản biện (MLSys 2026)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: (tài liệu có sẵn; tra tại mlsys.org)
- File đã tải: references/MLSys-2026-adr-an-agentic-detection-systemforenterprise-agentic-ai-security-Paper-Conference.pdf (có sẵn)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Hệ phát hiện dùng agent cho doanh nghiệp; tham khảo kiến trúc khi AI tham gia vào pipeline phát hiện.

## ⭐ Wazuh documentation — Architecture
- Tác giả, năm: Wazuh Inc., truy cập 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: tài liệu chính thức nhà cung cấp
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://documentation.wazuh.com/current/getting-started/architecture.html
- File đã tải: references/02_edr_architecture/2026_wazuh_architecture_docs.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Kiến trúc agent - server - indexer - dashboard của Wazuh; đối tượng so sánh gần nhất với mô hình Agent-Manager-Dashboard của LARP.

## OSSEC Documentation
- Tác giả, năm: OSSEC project, truy cập 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: tài liệu chính thức nhà cung cấp
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://www.ossec.net/docs/
- File đã tải: references/02_edr_architecture/2026_ossec_documentation.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: HIDS mã nguồn mở kinh điển (phân tích log, kiểm tra toàn vẹn file, active response); đối chiếu FIM và phản ứng của LARP.

## Velociraptor Overview
- Tác giả, năm: Velociraptor project (Rapid7), truy cập 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: tài liệu chính thức nhà cung cấp
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://docs.velociraptor.app/docs/overview/
- File đã tải: references/02_edr_architecture/2026_velociraptor_overview_docs.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Nền tảng thu thập và điều tra endpoint mã nguồn mở; so sánh phần thu thập bằng chứng/điều tra của LARP.

## ⭐ Sigma Rules Specification (v2.1.0)
- Tác giả, năm: SigmaHQ, truy cập 2026
- Nhóm liên quan: 02 - Kiến trúc EDR / HIDS
- Nguồn: tài liệu chính thức (đặc tả của dự án mã nguồn mở)
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md
- File đã tải: references/02_edr_architecture/2026_sigmahq_sigma_rules_specification.pdf (+ bản .md gốc)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Đặc tả định dạng Sigma mà bộ biên dịch rule của LARP phải tuân theo; dùng để kiểm tra rule sinh ra hợp lệ.

# 03 - Chấm điểm rủi ro & giảm alert fatigue

## That Escalated Quickly: An ML Framework for Alert Prioritization
- Tác giả, năm: Ben Gelman và cộng sự, 2023
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint (nộp USENIX Security, chưa rõ kết quả)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2302.06648
- File đã tải: references/03_risk_scoring/2023_gelman_alert_prioritization.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Ưu tiên cảnh báo bằng ML để giảm alert fatigue trong SOC; đối chiếu với chấm điểm và ngưỡng tạo sự cố của LARP.

## ⭐ AI-Driven Security Alert Screening and Alert Fatigue Mitigation in Security Operations Centers: A Survey
- Tác giả, năm: Samuel Ndichu và cộng sự, 2026
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint (survey, nộp ACM Computing Surveys)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2605.08316
- File đã tải: references/03_risk_scoring/2026_ndichu_alert_fatigue_survey.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Survey 2015-2026 về sàng lọc cảnh báo và giảm alert fatigue; khung phân loại lọc / phân loại / tương quan / ngữ cảnh hóa dùng cho chương tổng quan.

## MITRE ATT&CK Applications in Cybersecurity and The Way Forward
- Tác giả, năm: Yuning Jiang và cộng sự, 2025
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint (tổng hợp 417 bài có phản biện)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2502.10825
- File đã tải: references/03_risk_scoring/2025_jiang_mitre_attack_applications.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Tổng quan ứng dụng MITRE ATT&CK, gồm ưu tiên hóa; nền cho việc gán kỹ thuật MITRE vào bằng chứng.

## Investigating co-occurrences of MITRE ATT\&CK Techniques
- Tác giả, năm: Md Rayhanur Rahman và cộng sự, 2022
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2211.06495
- File đã tải: references/03_risk_scoring/2022_rahman_attack_cooccurrence.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Các kỹ thuật ATT&CK thường đi cùng nhau; cơ sở cho việc cộng trọng số các giai đoạn trong chuỗi tấn công web.

## ⭐ Real-time Anomaly Detection for Multivariate Data Streams
- Tác giả, năm: Kenneth Odoh, 2022
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2209.12398
- File đã tải: references/03_risk_scoring/2022_odoh_streaming_anomaly_ewma.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Phát hiện bất thường trên luồng dữ liệu bằng PEWMA; tham chiếu học thuật cho làm mượt EMA (α = 0,35) trong risk score.

## A Hierarchical Security Events Correlation Model for Real-time Cyber Threat Detection and Response
- Tác giả, năm: Herbert Maosa và cộng sự, 2023
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2312.01219
- File đã tải: references/03_risk_scoring/2023_maosa_event_correlation.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Mô hình tương quan sự kiện phân cấp để giảm số cảnh báo; liên quan việc gộp sự cố (ví dụ HTTP detection vào sự cố chuỗi).

## ⭐ NoDoze: Combatting Threat Alert Fatigue with Automated Provenance Triage
- Tác giả, năm: Wajih Ul Hassan và cộng sự, 2019
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: hội nghị có phản biện (NDSS 2019)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage/
- File đã tải: references/03_risk_scoring/2019_hassan_nodoze_alert_fatigue.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Giảm 86% cảnh báo giả bằng chấm điểm bất thường trên đồ thị provenance; nguồn có phản biện cho bài toán alert fatigue mà risk score LARP nhắm tới.

## ⭐ NIST/SEMATECH e-Handbook of Statistical Methods — 6.3.2.4 EWMA Control Charts
- Tác giả, năm: NIST, truy cập 2026
- Nhóm liên quan: 03 - Chấm điểm rủi ro & giảm alert fatigue
- Nguồn: tài liệu kỹ thuật chính thức (cơ quan tiêu chuẩn Hoa Kỳ)
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://www.itl.nist.gov/div898/handbook/pmc/section3/pmc324.htm
- File đã tải: references/03_risk_scoring/2026_nist_ewma_control_chart.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Định nghĩa chuẩn của EWMA và cách chọn hệ số λ; trích dẫn cho công thức smoothed = 0,35·raw + 0,65·previous.

# 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)

## Retrieval-Augmented Generation for Knowledge-Intensive NLP Tasks
- Tác giả, năm: Patrick Lewis và cộng sự, 2020
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: hội nghị có phản biện (NeurIPS 2020)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2005.11401
- File đã tải: references/04_evidence_grounded_qa/2020_lewis_rag.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Bài gốc về RAG; nền lý thuyết cho việc đưa bằng chứng có cấu trúc vào prompt thay vì để mô hình tự nhớ.

## ⭐ Enabling Large Language Models to Generate Text with Citations
- Tác giả, năm: Tianyu Gao và cộng sự, 2023
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: hội nghị có phản biện (EMNLP 2023)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2305.14627
- File đã tải: references/04_evidence_grounded_qa/2023_gao_alce_citations.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Benchmark ALCE: sinh câu trả lời kèm trích dẫn và đo độ đúng của trích dẫn; tương ứng yêu cầu mỗi khẳng định phải gắn fact/Evidence ID trong Risk Analyst.

## ⭐ RARR: Researching and Revising What Language Models Say, Using Language Models
- Tác giả, năm: Luyu Gao và cộng sự, 2022
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: hội nghị có phản biện (ACL 2023)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2210.08726
- File đã tải: references/04_evidence_grounded_qa/2022_gao_rarr.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Sửa lại đầu ra LLM dựa trên bằng chứng tìm được (attribution); cùng tinh thần với verify_answer() và vòng sinh-kiểm tra-sửa.

## FActScore: Fine-grained Atomic Evaluation of Factual Precision in Long Form Text Generation
- Tác giả, năm: Sewon Min và cộng sự, 2023
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: hội nghị có phản biện (EMNLP 2023)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2305.14251
- File đã tải: references/04_evidence_grounded_qa/2023_min_factscore.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Tách câu trả lời thành các 'atomic fact' để chấm độ chính xác; gợi ý cách đo tỷ lệ khẳng định có căn cứ của Q&A.

## IRCopilot: Automated Incident Response with Large Language Models
- Tác giả, năm: Xihuan Lin và cộng sự, 2025
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2505.20945
- File đã tải: references/04_evidence_grounded_qa/2025_lin_ircopilot.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Copilot LLM cho ứng phó sự cố; so sánh với Trợ lý ứng phó của LARP (LARP chỉ đề xuất, không tự thực thi).

## ⭐ LLMs in the SOC: An Empirical Study of Human-AI Collaboration in Security Operations Centres
- Tác giả, năm: Ronal Singh và cộng sự, 2025
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: arXiv preprint (đang phản biện)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2508.18947
- File đã tải: references/04_evidence_grounded_qa/2025_singh_llms_in_soc.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Nghiên cứu thực nghiệm 3.090 câu hỏi của 45 analyst SOC với LLM; dữ liệu thực tế về loại câu hỏi analyst hay hỏi, hữu ích cho cây ý định tầng 1.

## ⭐ Hallucination-Resistant Security Planning with a Large Language Model
- Tác giả, năm: Kim Hammar và cộng sự, 2026
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: hội nghị có phản biện (IEEE/IFIP NOMS 2026)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2602.05279
- File đã tải: references/04_evidence_grounded_qa/2026_hammar_hallucination_resistant_planning.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Dùng LLM làm hỗ trợ quyết định ứng phó có cơ chế chống bịa; gần với Response Assist (AI chỉ chọn trong tập hành động của policy).

## AttackQA: Development and Adoption of a Dataset for Assisting Cybersecurity Operations using Fine-tuned and Open-Source LLMs
- Tác giả, năm: Varun Badrinath Krishna, 2024
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2411.01073
- File đã tải: references/04_evidence_grounded_qa/2024_krishna_attackqa.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Bộ dữ liệu Q&A an ninh mạng và hệ RAG cho analyst SOC dùng LLM mã nguồn mở; tham khảo cho đánh giá Q&A chạy cục bộ.

## What is Microsoft Security Copilot?
- Tác giả, năm: Microsoft, truy cập 2026
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng (grounded QA)
- Nguồn: tài liệu chính thức nhà cung cấp
- Độ tin cậy ước tính: Trung bình - tài liệu kỹ thuật chính thức
- Link gốc: https://learn.microsoft.com/en-us/copilot/security/microsoft-security-copilot
- File đã tải: references/04_evidence_grounded_qa/2026_microsoft_security_copilot_docs.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Mô tả kiến trúc plugin và luồng xử lý prompt của Security Copilot. Không tìm thấy whitepaper kiến trúc chính thức của Microsoft; bản 'How Copilot works with the Microsoft Security stack' chỉ thấy trên site bên thứ ba (flane.ch) nên không tải.

# 05 - Chỉ số và phương pháp đánh giá

## ⭐ Dos and Don'ts of Machine Learning in Computer Security
- Tác giả, năm: Daniel Arp và cộng sự, 2020
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: hội nghị có phản biện (USENIX Security 2022)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://arxiv.org/abs/2010.09470
- File đã tải: references/05_evaluation_metrics/2020_arp_dos_donts_ml_security.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Các lỗi phổ biến khi đánh giá hệ bảo mật dùng ML (rò rỉ dữ liệu, base rate, so sánh không công bằng); checklist cho chương đánh giá.

## Base-Rate Fallacy Redux and a Deep Dive Review in Cybersecurity
- Tác giả, năm: Robert F. Erbacher, 2022
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2203.08801
- File đã tải: references/05_evaluation_metrics/2022_erbacher_base_rate_redux.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Xem lại base-rate fallacy và vấn đề false positive trong phát hiện bất thường; bổ sung cho Axelsson.

## Performance Evaluation in High-Speed Networks by the Example of Intrusion Detection
- Tác giả, năm: Thomas Lukaseder và cộng sự, 2018
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/1805.11407
- File đã tải: references/05_evaluation_metrics/2018_lukaseder_ids_highspeed_perf.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Quy trình đo hiệu năng Snort và Suricata trên mạng tốc độ cao; tham khảo cách đo độc lập khi so sánh với Suricata.

## HIDBench: Benchmarking Large Language Models for Host-Based Intrusion Detection
- Tác giả, năm: Danyu Sun và cộng sự, 2026
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: arXiv preprint
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2605.21773
- File đã tải: references/05_evaluation_metrics/2026_sun_hidbench.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Benchmark LLM cho phát hiện xâm nhập dựa trên log máy (HIDS); có thể dùng làm mốc so sánh phần AI của LARP.

## ⭐ The Base-Rate Fallacy and the Difficulty of Intrusion Detection
- Tác giả, năm: Stefan Axelsson, 2000
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: tạp chí có phản biện (ACM TISSEC 3(3), 2000; bản đầu tại ACM CCS 1999)
- Độ tin cậy ước tính: Cao - có phản biện khoa học (peer-reviewed)
- Link gốc: https://dl.acm.org/doi/10.1145/357830.357849
- File đã tải: references/05_evaluation_metrics/2000_axelsson_base_rate_fallacy.pdf (bản do giảng viên host tại profsandhu.com)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Chứng minh tỷ lệ báo động giả là giới hạn chính của IDS; cơ sở lý thuyết để LARP báo FPR và số báo động giả/24h thay vì chỉ accuracy.

## A Realistic Experimental Comparison of the Suricata and Snort Intrusion-Detection Systems
- Tác giả, năm: Eugene Albin, Neil C. Rowe, 2012
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: bản do tác giả đăng tại NPS; thường được trích dẫn là IEEE AINA Workshops 2012 — cần kiểm chứng venue
- Độ tin cậy ước tính: Trung bình - cần kiểm chứng venue
- Link gốc: https://faculty.nps.edu/ncrowe/suricataeval_fina12.htm
- File đã tải: references/05_evaluation_metrics/2012_albin_suricata_snort_comparison.pdf (in từ trang web)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: So sánh độc lập (không do hãng thực hiện) Suricata và Snort về độ chính xác và hiệu năng; mẫu phương pháp khi so sánh LARP với Suricata.

## Multi-Dimensional Quality Evaluation of Open-Source IDS/IPS Tools: Zeek, Snort 3, and Suricata
- Tác giả, năm: Khagendra Thakurathi, Mohamod Ansari, 2026
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: luận văn thạc sĩ (Aalborg University) — tài liệu không qua phản biện hội nghị, cần kiểm chứng thêm
- Độ tin cậy ước tính: Trung bình - luận văn, chưa phản biện
- Link gốc: https://projekter.aau.dk/projekter/files/840242042/Multi_Dimensional_Quality_Evaluation_of_Open_Source_IDS_IPS_Tools.pdf
- File đã tải: references/05_evaluation_metrics/2026_thakurathi_zeek_snort_suricata_eval.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: So sánh độc lập Zeek, Snort 3, Suricata trên nhiều tiêu chí; nguồn mới nhất có cả Zeek cho bảng so sánh năng lực của LARP.

## ⭐ Scanning Capabilities of Nessus, Qualys and OpenVAS Vulnerability Scanner Tools for Vulnerable Operating Systems and Web Applications
- Tác giả, năm: Mehmet Kara, 2026
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: tạp chí có phản biện (EMO Bilimsel Dergi 16(2), Thổ Nhĩ Kỳ; bài nghiên cứu có ngày nhận/chấp nhận)
- Độ tin cậy ước tính: Trung bình - có phản biện nhưng là tạp chí khu vực
- Link gốc: https://www.emo.org.tr/ekler/96815a5e0a8b1c4_ek.pdf?dergi=1380
- File đã tải: references/05_evaluation_metrics/2026_kara_nessus_qualys_openvas.pdf
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Đo khả năng phát hiện lỗ hổng của OpenVAS (cùng Nessus, Qualys) trên hệ điều hành và web app có lỗ hổng sẵn; tham chiếu khi so sánh CVE scan của LARP với OpenVAS.

# Tài liệu có sẵn từ trước không thuộc nhóm nào

## Enterprise Deep Research: Steerable Multi-Agent Deep Research for Enterprise Analytics
- Tác giả, năm: Akshara Prabhakar và cộng sự, 2025
- Nhóm liên quan: không thuộc 5 nhóm
- Nguồn: arXiv preprint (2510.17797)
- Độ tin cậy ước tính: Trung bình - preprint chưa phản biện
- Link gốc: https://arxiv.org/abs/2510.17797
- File đã tải: references/edr_agent_manager.pdf (có sẵn, tên file dễ gây nhầm)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: LƯU Ý: 'EDR' ở đây là Enterprise Deep Research, KHÔNG phải Endpoint Detection & Response. Liên quan thấp tới LARP; nên đổi tên file hoặc bỏ khỏi danh mục tham khảo.

# Chỉ ghi link, không tải

## How Copilot works with the Microsoft Security stack (whitepaper)
- Tác giả, năm: không rõ (bản host bởi Fast Lane, 2024-2025)
- Nhóm liên quan: 04 - Hỏi đáp có căn cứ bằng chứng
- Nguồn: tài liệu không rõ nguồn - cần kiểm chứng thêm (site bên thứ ba, không phải microsoft.com)
- Độ tin cậy ước tính: Thấp - tài liệu quảng cáo/blog, cần đối chiếu thêm
- Link gốc: https://flane.ch/medi_a/pdf/How_Copilot_works_with_the_Microsoft_Security_Stack_Whitepaper.PDF
- File đã tải: không tải (nguồn không chính thức)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Chỉ dùng nếu xác minh được đây là tài liệu của Microsoft; ưu tiên trích Microsoft Learn.

## Benchmarking network vulnerability scanners (vulhub, 167 môi trường)
- Tác giả, năm: không rõ (slide deck, 2024)
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: tài liệu không rõ nguồn - cần kiểm chứng thêm
- Độ tin cậy ước tính: Thấp - tài liệu quảng cáo/blog, cần đối chiếu thêm
- Link gốc: https://www.slideshare.net/slideshow/benchmarking-our-network-vulnerability-scanner/269357731
- File đã tải: không tải (slide không rõ tác giả, có thể do hãng làm)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Có số liệu Nessus/OpenVAS trên vulhub, nhưng cần tìm báo cáo gốc trước khi trích dẫn.

## Evaluating Efficacy of Network Forensic Tools: A Comparative Analysis of Snort, Suricata, and Zeek
- Tác giả, năm: SANS Institute (bài whitepaper của học viên SANS), không rõ năm chính xác
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: whitepaper thương mại (SANS Reading Room, không qua phản biện học thuật)
- Độ tin cậy ước tính: Thấp - tài liệu quảng cáo/blog, cần đối chiếu thêm
- Link gốc: https://sans.org/white-papers/evaluating-efficacy-of-network-forensic-tools-comparative-analysis-snort-suricata-zeek-addressing-cyber-vulnerabilities
- File đã tải: chỉ có abstract, xem link (tải PDF cần đăng ký tài khoản SANS)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: So sánh độc lập Snort/Suricata/Zeek trong điều tra mạng; có thể dùng bổ sung cho bảng so sánh năng lực, nhưng nên ưu tiên nguồn có phản biện.

## Snort vs Suricata (bài báo môn học, Clarkson University)
- Tác giả, năm: sinh viên Clarkson University (CS644), không rõ năm
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: tài liệu không rõ nguồn - cần kiểm chứng thêm (bài tập môn học)
- Độ tin cậy ước tính: Thấp - tài liệu quảng cáo/blog, cần đối chiếu thêm
- Link gốc: https://lin-web.clarkson.edu/class/cs644/ids/Paper/build/PDF/SnortVsSuricata.pdf
- File đã tải: không tải (bài môn học, độ tin cậy thấp)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Chỉ dùng để tham khảo cách dựng thí nghiệm; không nên trích dẫn chính thức.

## OpenVAS vs Nessus (blog của Intruder)
- Tác giả, năm: Intruder (nhà cung cấp dịch vụ quét lỗ hổng), không rõ năm
- Nhóm liên quan: 05 - Chỉ số và phương pháp đánh giá
- Nguồn: whitepaper thương mại / blog của hãng (có lợi ích cạnh tranh)
- Độ tin cậy ước tính: Thấp - tài liệu quảng cáo/blog, cần đối chiếu thêm
- Link gốc: https://intruder.io/blog/openvas-vs-nessus
- File đã tải: không tải (tài liệu của hãng, không phải benchmark độc lập)
- Ngày truy cập: 15/12/2026
- Ghi chú liên quan tới LARP: Không dùng làm bằng chứng; dùng bài của Kara (2026) cho so sánh OpenVAS.
