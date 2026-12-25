# LARP EDR — Luồng hoạt động của các AI agent

Tài liệu này mô tả từng AI agent trong Manager: agent giải quyết vấn đề gì, được gọi từ đâu, đi qua những hàm và
file nào, và các lớp kiểm soát an toàn quanh mô hình. Đường dẫn tính từ gốc repo. Số dòng có thể lệch khi code đổi;
tên hàm là mốc tin cậy hơn.

## 1. Tổng quan

Dự án có sáu AI agent chạy trong Manager, cộng trợ lý CVE và bot Telegram thêm sau (xem cuối mục này). Tất cả theo
cùng một nguyên tắc:

> **Mô hình chỉ diễn giải, không quyết định.** Số liệu, bằng chứng, điểm rủi ro và quyền hành động đều do code xác định
> (deterministic) tính. Đầu ra của mô hình phải theo JSON schema, rồi qua một bộ kiểm tra bằng code. Sai thì bị loại và
> thay bằng kết quả tổng hợp từ dữ liệu, có ghi rõ "không phải AI".

| # | Agent | Vấn đề giải quyết | Kích hoạt | File chính |
|---|---|---|---|---|
| 1 | **AI Triage** (Phân tích sự cố) | Analyst không kịp đọc hết bằng chứng của mỗi sự cố; cần phân loại và gán MITRE có căn cứ | Tự động khi tạo sự cố, hoặc bấm "Phân tích lại" | `ai_triage_service.py` |
| 2 | **AI Risk Analyst** (Hỏi–đáp) | Analyst cần hỏi nhanh "vì sao điểm 75", "có đăng nhập thành công không" mà không đọc từng bảng | Gõ câu hỏi trong tab Phân tích AI | `risk_analyst.py` + cây ý định |
| 3 | **Trợ lý ứng phó AI** (Response Assist) | Chọn hành động ứng phó hợp lý cho sự cố HTTP/web mà không để AI tự chặn | Tab "Trợ lý ứng phó AI" | `response_assist_router.py`, `assist_policy.py` |
| 4 | **Gợi ý phản ứng cũ** (AI Suggestion) | Gợi ý nhanh một hành động cho sự cố trên máy (không phải HTTP) | Nút trong tab Phân tích AI | `ai_response_service.py` |
| 5 | **Rule Assistant / AI Harvest** | Viết rule Sigma từ mô tả tiếng Việt hoặc từ bài CTI mà không cần biết cú pháp Sigma | Trang AI Harvest / Rule Assistant | `rule_generator.py`, `rule_assistant.py`, `harvest_service.py`, `validation_service.py` |
| 6 | **AI Vulnerability Analyst** | Giải thích các CVE đã xác minh trên một máy bằng tiếng Việt | Trang Giám sát CVE | `vuln_intel/ai_analyst.py` |

**Mô hình đang dùng (cập nhật 25/12/2026).** Bảng trên viết ngày 15/12/2026, khi mọi agent dùng chung
`sec-q5:latest`. Hiện nay chia theo ranh giới dữ liệu:

| Việc | Mô hình | Dữ liệu |
|---|---|---|
| Triage sự cố (1), trợ lý ứng phó (3, 4), soạn luật (5), giải thích CVE theo máy (6) | Cục bộ: `AI_MODEL`, mặc định `sec-q5:latest` (Foundation-Sec-8B trên Ollama, CPU) | Không rời máy |
| Hỏi–đáp sự cố (2) — "Agent C" | Phần lớn câu do mã trả lời từ bằng chứng (cây ý định, dưới 1 giây); câu còn lại dùng mô hình cục bộ `AI_ANALYST_LOCAL_MODEL` (mặc định `qwen2.5:7b-instruct-q4_K_M`). `AI_ANALYST_FORCE_LOCAL` mặc định là cục bộ | Không rời máy, trên web lẫn Telegram |
| Trợ lý CVE trên trang Lỗ hổng — "Agent A" (`services/cve_agent/`) | Đám mây: `AI_CHAT_MODEL` (Gemini) | Chỉ câu hỏi và dữ liệu CVE công khai |
| Kiểm định luật — "Agent B" | Không gọi mô hình, chỉ là mã | Không rời máy |

Bot Telegram (`services/telegram/`) dùng lại đúng lõi hỏi–đáp của Agent C cho nút Phân tích và câu hỏi tự do, và
chuyển câu tra CVE công khai sang Agent A; xem [../van-hanh/TELEGRAM_BOT.md](../van-hanh/TELEGRAM_BOT.md). Trên máy
dự phòng không có Ollama: câu cần mô hình được trả lời bằng phần tính từ bằng chứng và ghi rõ mô hình tạm không có.
Giao diện không hiển thị tên mô hình.

Thành phần dùng chung (mục 8): `ai_client.py` / `ollama_json.py` (gọi mô hình), `decision_trace.py` (ghi từng bước),
`reasoning.py` (vòng Sinh → Kiểm tra → Sửa), `alert_context_projector.py` (chiếu bằng chứng), các bộ nhớ đệm.

```
               Agent (máy trạm) ──WebSocket──▶ Manager: luật phát hiện ─▶ chấm điểm rủi ro ─▶ tạo sự cố
                                                                                     │
          ┌──────────────────────────────────────────────────────────────────────────┤ create_task
          ▼                                                                          ▼
  [1] AI Triage ──▶ AIAnalysis (phân loại, MITRE, bằng chứng)        Dashboard / tab Phân tích AI
          │                                                                          │
          ├──▶ [4] Gợi ý phản ứng cũ (sự cố trên máy)          [2] Hỏi–đáp ◀────────┤ analyst hỏi
          │                                                     [3] Trợ lý ứng phó ◀─┤ analyst bấm
          ▼                                                                          │
  Threat Memory (dùng lại kết luận cho cùng mẫu tấn công)       [5] Rule Assistant ◀─┤ trang AI Harvest
                                                                [6] CVE Analyst    ◀─┘ trang CVE
  Agent 1–6 ──▶ ollama_json / ai_client ──▶ Ollama (mô hình cục bộ, CPU)
  Mọi agent ──▶ decision_trace (PostgreSQL + SSE) ──▶ giao diện "Quá trình suy luận"
```

---

## 2. AI Triage: phân tích sự cố

**Vấn đề:** mỗi sự cố có hàng chục bản ghi (HTTP, xác thực, tiến trình, kết nối, file). Analyst cần một nhận định ban
đầu: đây là loại tấn công gì, bằng chứng nào chứng minh, kỹ thuật MITRE nào. Mô hình 8B dễ "bịa" PID, IP hay kỹ thuật,
nên mọi kết luận phải trích đúng mã bằng chứng có thật.

### Kích hoạt
- Tự động khi sự cố được tạo:
  - `manager/app/services/incident/incident_service.py`: `_safe_trigger_ai_triage()`, chạy qua `asyncio.create_task`.
  - `manager/app/websocket/agent_ws.py`: `_run_ai_triage()`, cho sự cố do luật Sigma/chuỗi xâm nhập web sinh ra.
- Thủ công:
  - `POST /api/v1/incidents/{id}/ai-analysis/regenerate` (`incident_router.py`)
  - `POST /api/v1/ai/incidents/{id}/analysis/run` (`threat_memory_router.py`), có chọn chạy mới hay dùng bộ nhớ.

### Luồng hàm (`manager/app/services/ai/ai_triage_service.py`)

```
AITriageService.analyze_incident(incident_id, manual, use_memory)
 ├─ trace_broker.get_or_create_run()             tạo AIAnalysisRun để giao diện theo dõi
 ├─ triage_queue.submit(key, _run)               triage_router.TriageQueue: 1 lượt suy luận/lúc, hàng chờ AI_TRIAGE_MAX_WAITING
 │     (hàng chờ đầy → _save(..., "queue_saturated") = kết quả dự phòng)
 └─ _run()
     ├─ slot.acquire()                           chờ tới lượt dùng mô hình (AI_TRIAGE_QUEUE_WAIT_SECONDS, mặc định không giới hạn)
     ├─ INCIDENT_LOADED
     ├─ EVIDENCE_RETRIEVAL   load_alert_context()            alert_context_projector.py
     ├─ RISK_RULE_EXPLANATION  enrich_rule_mapping()          knowledge/triage_retriever.py
     ├─ PROCESS_NETWORK_CORRELATION
     ├─ threat_memory.build_fingerprint()        dấu vân tay hành vi của sự cố
     ├─ route_triage()                           triage_router.py: SINGLE_PASS | MULTI_PHASE | SKIP_LLM
     ├─ CACHE_LOOKUP  threat_memory.lookup()
     │     EXACT  → _reuse(): gắn lại mẫu cũ vào mã bằng chứng mới, kiểm tra lại, KHÔNG gọi mô hình
     │     SEMANTIC → đưa ca tương tự vào prompt làm tham khảo (không phải bằng chứng)
     ├─ MODEL_INFERENCE  _infer()
     │     retrieve_references()                 trích tri thức MITRE/kb (knowledge/kb_store.py)
     │     [MULTI_PHASE] _request(EvidenceAssessment)   giai đoạn 1: chọn bằng chứng trọng yếu
     │     _request(TriageVerdict)
     │        prepare_prompt()                   đếm token bằng tokenizer thật (triage_tokens.py), cắt bằng chứng tùy chọn
     │        analysis_cache.get()               L1: cùng input chính xác → dùng lại đầu ra đã kiểm
     │        ai_client.generate(strict=True, format_schema=...)
     │        parse_output()                     triage_schema.py: mọi evidence_id phải nằm trong tập đã gửi
     │     validate_verdict()                    MITRE phải được bằng chứng cho phép (permitted_techniques)
     ├─ _learn()  threat_memory.store()          lưu mẫu kết luận để lần sau dùng lại
     └─ _save()                                  ghi AIAnalysis; lỗi/timeout → fallback_verdict() có nhãn "Phân tích dự phòng"
```

- Sự cố chuỗi xâm nhập web dùng thêm `chain_report.render()` để viết báo cáo tiếng Việt từ bằng chứng.
- Mô hình chỉ đóng góp phân loại và độ tin cậy.

### Kiểm soát an toàn
- **Prompt có ngân sách token.** Bằng chứng bắt buộc không bao giờ bị cắt. Nếu riêng phần bắt buộc đã vượt ngân sách,
  hệ thống trả `PROMPT_BUDGET_EXCEEDED` và dùng fallback, không gửi bằng chứng thiếu.
- **Kết luận phải trích đúng bằng chứng.** Mỗi kết luận trích mã bằng chứng (P1, N2, F3…). Mã không có trong prompt làm
  `parse_output` từ chối cả kết quả.
- **Threat Memory không thay quyết định.** Bộ nhớ không đổi điểm hay mức độ và không tạo hành động. Rule bị sửa hoặc tắt
  sẽ vô hiệu các mục nhớ liên quan (`threat_memory.invalidate_rule()`).

### Giao diện
- `frontend/src/components/incidents/AIAnalysisTab.jsx` hiển thị kết quả phân tích.
- `DecisionTracePanel.jsx` hiển thị từng bước suy luận.
- `AnalysisSourcePanel.jsx` cho biết nguồn kết quả: AI mới, Threat Memory hay dự phòng.

---

## 3. AI Risk Analyst: Hỏi–đáp ba tầng

**Vấn đề:** analyst muốn hỏi bằng tiếng Việt về một sự cố. Trên CPU, mô hình sinh khoảng 2,5 token/giây, nên một câu
trả lời AI mất vài phút. Mô hình cũng có thể bị câu hỏi gài bẫy dắt đi ("điểm 99 đúng không", "đã chặn IP rồi
nhỉ"). Giải pháp là ba tầng: tầng nào trả lời được thì dừng ở tầng đó.

### Kích hoạt
- `POST /api/v1/ai/incidents/{id}/questions` (`threat_memory_router.py`). API trả `run_id` ngay, phần trả lời chạy
  nền và đẩy kết quả qua SSE `GET /api/v1/ai/runs/{run_id}/stream`.
- Hủy câu hỏi: `risk_analyst.cancel_model_call(run_id)`.

### Luồng hàm (`manager/app/services/ai/risk_analyst.py`)

```
answer_question(run_id, incident_id, question, previous_run_id)
 └─ _answer()
     ├─ build_toolbox()           ReadOnlyToolbox: read_evidence, read_risk_breakdown, read_detection_rule
     ├─ INCIDENT_LOADED, EVIDENCE_RETRIEVAL (summarize_evidence_bundle), MATCHED_RULES,
     │  RISK_RULE_EXPLANATION (reconcile), ALTERNATIVE_EXPLANATIONS (alternatives)
     ├─ collect_facts()           danh sách dữ kiện F1, F2… (điểm, luật, đăng nhập, hành động…) kèm mã bằng chứng
     ├─ load_conversation()       hỏi tiếp: tối đa 3 lượt trước, chỉ lấy câu trả lời đã qua kiểm tra
     ├─ classify()                question_intent.py + qa_intent_tree.py
     │
     ├─ TẦNG 1: cây ý định → deterministic_conclusion() → qa_handlers.h_*()     (< 1 giây, không gọi AI)
     │      câu hỏi khớp trọn → dừng ở đây (fallback_reason = fast_path)
     ├─ TẦNG 2: qa_store.cache_get(key)                                       (bộ nhớ đệm khóa chính xác)
     │      key = SHA-256(sự cố + evidence_hash + câu chuẩn hóa + model + tree_version + chuỗi hội thoại)
     │      trúng → verify_answer() lại trên dữ liệu hôm nay → dùng
     └─ TẦNG 3: LLM_SLOT.acquire() (1 yêu cầu/lúc, hàng chờ AI_ANALYST_MAX_QUEUE)
            gửi ngay câu trả lời tạm từ dữ liệu qua SSE
            generate_verified(generate, verify)              reasoning.py
               generate → ollama_json.generate_json(stream, on_token → "AI đang viết… x/400 token")
               verify   → verify_answer()
            đạt → qa_store.cache_put(); không đạt / timeout / bận → câu trả lời từ dữ liệu
     └─ write_answer_log()        bảng qa_answer_log: tầng, thời gian, số token, lý do fallback
```

### Tầng 1: cây ý định
- `qa_intent_tree.py` khai báo các nhánh: `score.*`, `evidence.auth.*`, `evidence.http`, `attack_class.*`,
  `rules.matched`, `data.missing`, `action.*`, `meta.injection`… Mỗi nhánh có mẫu khớp có dấu, không dấu và tiếng Anh,
  cùng mẫu loại trừ và câu ví dụ.
- `question_intent.py` chuẩn hóa câu hỏi, giữ nguyên từ phủ định, tách câu kép rồi khớp từng vế.
  - Không chắc thì không khớp. Vế không khớp được chuyển xuống tầng 2/3.
- `qa_handlers.py` gồm các hàm thuần, tính con số từ dữ liệu hiện tại.
  - Ví dụ: `h_auth_success()` trả lời "Ghi nhận 17 lần thất bại rồi 1 lần đăng nhập SSH thành công…".
  - Nhóm phản biện chặn câu gài bẫy: `h_score_mismatch`, `h_class_mismatch`, `h_privilege`, `h_action_claim` và
    `h_injection`.

### Bộ kiểm tra `verify_answer()`
Bộ kiểm tra loại câu trả lời AI khi câu đó:
- trích dữ kiện không có thật;
- nêu điểm khác điểm Detection Engine đã tính;
- nói đã thực thi lệnh, có quyền root hay RCE mà không có bằng chứng;
- tuyên bố đã chặn hay cô lập mà không có hành động thật.

Hỏi–đáp **chỉ đọc**: toolbox không đăng ký được hàm hành động nào (`reasoning.ReadOnlyToolbox`).

### Giao diện và thống kê
- `frontend/src/components/incidents/RiskAnalystQA.jsx` hiển thị chuỗi hội thoại, nhãn nguồn câu trả lời, tiến độ token
  và nút Hủy.
- `frontend/src/pages/QaStatistics.jsx`, chỉ Admin xem được, gọi `GET /api/v1/ai/qa/stats` để thấy tỉ lệ từng tầng,
  p95 và các câu chưa có nhánh.
- Bộ câu hỏi chuẩn để đánh giá: `manager/tests/eval/qa_benchmark.yaml` và `qa_benchmark.py`.

---

## 4. Trợ lý ứng phó AI (Response Assist)

**Vấn đề:** với tấn công web (SQLi, brute force HTTP…), analyst cần biết nên làm gì tiếp: thu thêm bằng chứng, chặn IP
tạm thời, giới hạn tốc độ, thu hồi phiên… AI không được tự chọn hành động ngoài danh sách chính sách cho phép, và không
được tự thực thi.

### Luồng (`manager/app/routers/v1/response_assist_router.py`)

```
POST /api/v1/incidents/{id}/response-proposals   (hoặc /batch)
 └─ _propose()
     ├─ scoped_incident(), operator()            kiểm quyền theo nhóm máy
     ├─ investigate()                            response/http_investigation.py: điều tra bằng code,
     │                                           sinh các đề xuất ứng viên (recommended_responses) kèm evidence_ids
     ├─ recommend()                              response/assist_policy.py
     │     analysis_cache.get()                  dùng lại lựa chọn cũ nếu input giống hệt
     │     triage_queue.submit(_infer)           dùng chung hàng chờ với Triage
     │     ai_client.generate(schema = ModelChoice)  mô hình chỉ được chọn: đúng ứng viên đó hoặc "no_action"
     │     lỗi / timeout → "policy_fallback"     dùng đề xuất của chính sách
     ├─ investigate() lần 2                      bằng chứng đổi trong lúc chờ AI → 409
     ├─ decision()                               assist_policy.py: ALLOW_AUTOMATIC chỉ cho "hướng dẫn khắc phục";
     │                                           mọi hành động khác → REQUIRE_APPROVAL
     └─ ghi ResponseAction (pending_approval / not_recommended) + audit log
```

- Thực thi chỉ xảy ra sau khi người duyệt, qua `POST /response-actions/{id}/{operation}`.
- `assist_worker.reconcile_pending()` đối soát các hành động đang chờ.
- Giao diện: `frontend/src/components/incidents/ResponseAssist.jsx` và thư mục `assist/`.

---

## 5. Gợi ý phản ứng cũ (AI Suggestion, sự cố trên máy)

**Vấn đề:** sự cố trên máy (tiến trình lạ, reverse shell) cần một gợi ý nhanh, ví dụ diệt tiến trình hay cô lập máy.

**Luồng** (`manager/app/services/ai/ai_response_service.py`):
1. `POST /incidents/{id}/ai-analysis/suggest-response` gọi `AIResponseService.suggest_response()`.
2. Hàm đọc phân tích Triage mới nhất, tiến trình nghi vấn, kết nối và ca tương tự.
3. Gọi `ai_client.generate()`.
4. `_validate_suggestion()` kiểm tra hành động và tham số, ví dụ PID phải đang tồn tại.
5. Ghi kết quả vào `AIAnalysis.suggested_action`.

**Áp dụng:** `apply_suggestion()` chỉ chuyển gợi ý sang `ResponseActionService`, có kiểm tra không áp dụng hai lần.
Hành động vẫn theo chế độ vận hành; ở Bán tự động phải có người duyệt.

**Chính sách:** `suggestion_policy()` chặn agent này với sự cố HTTP/chuỗi xâm nhập web. Loại sự cố đó dùng Trợ lý ứng phó
(mục 4).
- Kiểm tra qua `GET /incidents/{id}/ai-analysis/suggestion-policy`.
- Giao diện: `AISuggestionPanel.jsx` và `SuggestionPolicyGate.jsx`.

---

## 6. Rule Assistant và AI Harvest: tạo rule phát hiện

**Vấn đề:** viết rule Sigma cần biết cú pháp và trường dữ liệu Agent gửi. Mô hình 8B viết Sigma trực tiếp thường sai cú
pháp hoặc quá rộng, gây báo động giả.

### 6a. Rule Assistant (hội thoại, khuyến nghị)

> Pipeline chi tiết 4 lớp (IR, grounding bằng rule SigmaHQ, validator cứng, compiler + schema SigmaHQ) và script đo chất lượng: xem [AI_RULE_GENERATOR_PIPELINE.md](AI_RULE_GENERATOR_PIPELINE.md).

**Luồng** (`manager/app/services/ai/rule_generator.py`, `rule_assistant.py`):
1. API là `POST /api/v1/rules/assistant` hoặc `/assistant/runs` (bản có Decision Trace, `app/api/routes/rules.py`).
2. `rule_generator.run_turn()` chạy các bước:
   - `REQUEST_UNDERSTANDING`: `rule_assistant.extract()` gọi `generate_json`. Mô hình chỉ điền một "ý định phát hiện"
     nhỏ (tiến trình cha, tiến trình con, dòng lệnh…).
   - `ground()` bỏ mọi giá trị không xuất hiện trong lời người dùng. Giá trị bị bỏ được đổi thành câu hỏi lại
     (`questions()`).
   - `PLATFORM_LOGSOURCE` và `TELEMETRY_FIELDS` đối chiếu với tiến trình thật Agent đã gửi trong 24 giờ
     (`observed_options()`).
   - `CLARIFICATION` dừng lại hỏi khi còn thiếu thông tin.
   - `SIGMA_GENERATION`: `compile_rule()` là trình biên dịch cố định, biến ý định thành Sigma. **Mô hình không viết
     Sigma.**
   - `HISTORICAL_VALIDATION`: `validation_service.validate_rule()` (Agent B) chấm rule trên tập dữ liệu có nhãn, cộng
     `preview_recent()` chạy thử trên 24 giờ dữ liệu thật.
3. `POST /rules/assistant/create` lưu rule ở trạng thái chờ duyệt.

### 6b. AI Harvest (từ bài CTI)
1. `POST /api/v1/rules/harvest` gọi `HarvestService.harvest_from_cti()`.
2. `_call_llm_for_sigma()` gọi `raw_generate` với schema Sigma.
3. `_extract_and_validate_yaml()` và `harvest_context.validate_selection()` kiểm tra rule có khớp ngữ cảnh bài CTI không.
4. Rule được lưu thành `RuleCandidate(status="pending")`.

### Vòng đời rule
1. Rule mới ở trạng thái `pending`.
2. `/validate` chạy Agent B.
3. `/activate` bật rule. Có thể bật ở chế độ giám sát trước: rule chỉ ghi `rule_monitor_hits`, không tạo sự cố.
4. Rule bị sửa hoặc tắt sẽ vô hiệu Threat Memory liên quan.
5. Tab "🧩 Rule liên quan" trong chi tiết sự cố liên kết ngược tới rule đã kích hoạt.

Giao diện: `frontend/src/pages/AIHarvestPlayground.jsx`, `components/ai/RuleAssistant.jsx`, `pages/RuleDetail.jsx`.

---

## 7. AI Vulnerability Analyst: giải thích CVE

**Vấn đề:** danh sách CVE dài và khô. Analyst cần biết máy này bị ảnh hưởng thế nào, CVE nào ưu tiên. AI không được
khẳng định máy đã bị khai thác hay đã vá khi không có dữ liệu.

**Luồng** (`manager/app/services/vuln_intel/ai_analyst.py`):
1. `POST /api/v1/vuln-intel/agents/{id}/analyses` gọi `analyze()`, chạy nền.
2. `build_facts()` lấy dữ kiện từ database: finding, phiên bản gói, độ mới dữ liệu, hành vi máy. Mô tả CVE gốc được đưa
   vào như **dữ liệu không tin cậy**, không phải lệnh.
3. `model_stages()` gọi `generate_verified()` với `verify()`. Câu trả lời bị loại khi nêu CVE, phiên bản, CVSS hay
   MITRE không có trong dữ kiện, khi khẳng định máy đã bị khai thác, hoặc khi nói đã vá hay đã ứng phó.
4. Nếu sửa lại vẫn không đạt, hệ thống dùng `deterministic_summary()`.

Luồng đánh giá đầy đủ (thu inventory, đồng bộ CVE, đối chiếu, rồi AI) nằm trong `vuln_intel/orchestrator.py`
`run_assessment()`. Giao diện: `frontend/src/pages/CveMonitoring.jsx`.

---

## 8. Thành phần dùng chung

| File | Vai trò |
|---|---|
| `manager/app/services/ai/ai_client.py` | `AIClient.generate()` gọi `/api/chat` cho Triage và Response Assist; `time_limit()` đọc các biến giới hạn thời gian; `ollama_options()` dùng một `num_ctx` chung, `keep_alive` để giữ mô hình trong RAM |
| `manager/app/services/ai/ollama_json.py` | `raw_generate()` / `generate_json()` gọi `/api/generate` chế độ raw với khối suy nghĩ rỗng, để mô hình Foundation-Sec-Reasoning dành token cho JSON; có stream đếm token; `warm_up()` nạp mô hình khi Manager khởi động |
| `manager/app/services/ai/reasoning.py` | `ReadOnlyToolbox` (không đăng ký được hàm hành động), `StructuredExplanation`, `generate_verified()` (vòng Sinh → Kiểm tra → Sửa, số lần sửa có giới hạn) |
| `manager/app/services/ai/decision_trace.py` | `TraceRecorder` ghi từng bước (`start_stage`, `complete_stage`, `fail_stage`…) vào bảng `ai_decision_trace_events`; `TraceBroker` đẩy SSE tới giao diện; lọc bí mật và khối `<think>` trước khi lưu |
| `manager/app/services/ai/alert_context_projector.py` | Chiếu bằng chứng sự cố thành `AlertContext`: mỗi bản ghi một mã (P = tiến trình, N = kết nối mạng, F = dữ kiện hành vi như xác thực, HTTP), không suy đoán danh tính tiến trình |
| `manager/app/services/ai/triage_router.py` | `TriageQueue`: một lượt suy luận mỗi lúc trên CPU, dùng chung cho Triage và Response Assist |
| `manager/app/services/ai/analysis_cache.py` | Cache L1 khóa chính xác cho Triage và Response Assist (`ai_analysis_cache`); L2 mẫu sự cố đã gán nhãn; L3 cache tra cứu tri thức |
| `manager/app/services/ai/threat_memory.py` | Bộ nhớ theo mẫu tấn công (EXACT / SEMANTIC / FRESH / FALLBACK) cho Triage |
| `manager/app/services/ai/qa_store.py` | Cache tầng 2, nhật ký và thống kê của Hỏi–đáp |
| `manager/app/services/ai/knowledge/` | Kho tri thức MITRE và tài liệu bảo mật (`kb_store.py` dùng SQLite FTS5), `pattern_engine.py` xếp bằng chứng lên các "thang" mẫu tấn công |
| `frontend/src/components/incidents/DecisionTracePanel.jsx` | Hiển thị "Quá trình suy luận và kiểm chứng" |

### Biến cấu hình chính (`docker-compose.yml`, `.env.example`)

| Biến | Ý nghĩa |
|---|---|
| `AI_MODEL`, `OLLAMA_URL` | Mô hình và địa chỉ Ollama |
| `AI_NUM_CTX`, `AI_KEEP_ALIVE` | Kích thước ngữ cảnh chung; thời gian giữ mô hình trong RAM |
| `AI_TRIAGE_QUEUE_WAIT_SECONDS`, `AI_TRIAGE_TIMEOUT_SECONDS` | Thời gian chờ tới lượt và chờ trả lời của Triage; để trống nghĩa là không giới hạn |
| `AI_TRIAGE_MAX_WAITING` | Số sự cố tối đa trong hàng chờ Triage (mặc định 8) |
| `AI_ANALYST_TIMEOUT_SECONDS`, `AI_ANALYST_MAX_QUEUE`, `AI_ANALYST_MAX_REVISIONS`, `AI_ANALYST_NUM_PREDICT` | Giới hạn của Hỏi–đáp tầng 3 |
| `QA_CACHE_TTL_DAYS`, `QA_LOG_RETENTION_DAYS` | Hạn dùng cache và thời gian giữ nhật ký của Hỏi–đáp |

---

## 9. Các nguyên tắc chung

1. **Bằng chứng trước, AI sau.** Code tính số liệu và chiếu bằng chứng. AI chỉ nhận phần đã chiếu, có mã, và phải trích
   mã đó.
2. **Đầu ra có schema và được kiểm bằng code.** Không có kết quả AI nào được dùng trước khi qua kiểm tra.
3. **AI không thực thi.** Toolbox chỉ đọc. Mọi hành động đi qua chính sách và chế độ vận hành; ở Bán tự động cần người
   duyệt. Máy có mức quan trọng "critical" cần duyệt cả ở Full Auto.
4. **Thất bại vẫn trung thực.** Timeout, lỗi hay câu trả lời bị loại đều dẫn tới kết quả tổng hợp từ dữ liệu, gắn nhãn
   "không phải AI". Lý do (`OLLAMA_TIMEOUT`, `llm_busy`, `verification_failed`…) hiện trong Decision Trace.
5. **Tối ưu cho CPU.** Tránh gọi AI khi có thể (cây ý định, Threat Memory, cache khóa chính xác). Prompt ngắn, giới hạn
   số token sinh, chỉ một lượt suy luận mỗi lúc.
