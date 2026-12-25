# AI Rule Generator — pipeline 4 lớp

Tài liệu mô tả cách LARP biến một mô tả bằng ngôn ngữ tự nhiên thành rule Sigma chạy được trên Detection Engine.
Nguyên tắc: **mô hình AI chỉ suy luận ý định, không viết cú pháp**; mọi kiểm tra là code; người dùng duyệt rule
trước khi rule được phép tạo sự cố.

## Tổng quan

```
Mô tả NL ──► [0] Kiểm tra yêu cầu (luật cố định)
                 │  brute force / XSS / SQLi / "không có log" … → từ chối có giải thích (UNSUPPORTED_REQUIREMENT)
                 ▼
             [1] Grounding: tìm rule SigmaHQ tương tự (so khớp từ khóa)
                 ▼
             [2] Mô hình AI điền IR (JSON schema ép kiểu); có rule tham chiếu thì sửa IR của rule đó
                 ▼
             [3] ground(): giá trị người dùng không viết ra bị loại
                 └ nếu giá trị đến từ rule tham chiếu → thành GỢI Ý, phải được người dùng xác nhận
                 ▼
             [4] Validator cứng: RuleIR (pydantic) + câu hỏi làm rõ + trường Agent hợp lệ → NEEDS_CLARIFICATION
                 ▼
             [5] Compiler cố định IR → Sigma YAML (id uuid5 ổn định) + kiểm tra JSON schema SigmaHQ
                 ▼
             [6] Kiểm tra engine/chất lượng, chạy thử trên dữ liệu có nhãn và 24 giờ telemetry thật
                 ▼
             Lưu rule_candidates (status = monitoring: chấm trên dữ liệu thật, KHÔNG tạo sự cố)
                 ▼
             Người dùng bấm "Kích hoạt" (/rules/{id}/activate) → status = active  ← bước duyệt bắt buộc
```

| Bước | File / hàm | Có gọi AI? |
|---|---|---|
| 0 | `rule_assistant.request_constraints()` | Không |
| 1 | `rule_grounding.find_reference()` | Không |
| 2 | `rule_assistant.extract_grounded()` → `ollama_json.generate_json()` | **Có** (một lần cho mỗi tin nhắn mới) |
| 3 | `rule_assistant.ground()`, `rule_grounding.split_suggestions()` | Không |
| 4 | `rule_ir.validate_ir()`, `rule_assistant.questions()`, `rule_grounding.suggestion_questions()`, `rule_ir.field_problems()` | Không |
| 5 | `rule_assistant.compile_rule()`, `sigma_schema.validate()` | Không |
| 6 | `rule_generator.rule_checks()`, `validation_service.validate_rule()`, `rule_assistant.preview_recent()` | Không (giải thích FP có thể dùng AI, tùy cấu hình) |

Điều phối một lượt hội thoại: `rule_generator.run_turn()`; API: `POST /api/v1/rules/assistant` (và `/assistant/runs`
có Decision Trace qua SSE), `POST /api/v1/rules/assistant/create`, `POST /api/v1/rules/{id}/activate`.

## Lớp 1 — Intermediate Representation (IR)

IR là "ý định phát hiện" mà giao diện Rule Assistant đang hiển thị và cho sửa trực tiếp. Tên các ô giữ nguyên
để không đổi giao diện; `rule_ir.RuleIR` (pydantic, `extra="forbid"`) là lớp kiểm tra chặt phía sau.

| Ô IR | Ý nghĩa | Trường Sigma sinh ra | Trường telemetry Agent |
|---|---|---|---|
| `platform` | `linux` / `windows` | `logsource.product` (category luôn `process_creation`) | — |
| `parent` | tiến trình/script cha (vd. `nginx`, `vulnerable_web/app.py`) | `ParentCommandLine\|contains` | `parent_cmdline` (Manager suy ra từ snapshot) |
| `child` | tiến trình cần phát hiện (vd. `whoami`; `shell` = mọi shell của nền tảng) | `Image\|endswith` | `exe` |
| `command` | từ khóa dòng lệnh | `CommandLine\|re` (ranh giới từ chỉ đặt ở đầu/cuối là chữ) | `cmdline` |
| `chaining` | có ký tự nối lệnh `; \| & \` $(` | `CommandLine\|re` | `cmdline` |
| `severity` | low / medium / high / critical | `level` | — |
| `mitre` | mã ATT&CK | `tags: attack.tXXXX` | — |
| `title` | tiêu đề | `title` | — |
| `parent_hint` | mô tả cha khi chưa có tên (chỉ để hỏi lại) | không vào rule | — |

Mô hình chỉ được trả JSON đúng `INTENT_SCHEMA` (Ollama `format` = JSON schema). Mô hình **không viết YAML**.

## Lớp 2 — Compiler cố định IR → Sigma

`rule_assistant.compile_rule(intent, description, reference=None)` là hàm thuần: không gọi mô hình, không đọc
đồng hồ, không ngẫu nhiên.

- `id` = `uuid5(namespace cố định, JSON chuẩn hóa của IR + mô tả + id rule tham chiếu)`: cùng đầu vào luôn cùng
  `id` và cùng YAML (test `test_compile_is_deterministic_and_has_a_stable_uuid` biên dịch 25 lần).
- Không ghi `date` để giữ tính tất định.
- Có rule tham chiếu: thêm `related: [{id, type: derived}]`, `author` gốc, `references` (link rule gốc),
  `license: DRL-1.1` — đúng điều kiện ghi công của giấy phép DRL 1.1.
- Kiểm tra trước khi trả về: `RuleIR`, hỗ trợ của Detection Engine (`sigma_runtime.check_support`), trường Agent
  (`rule_ir.field_problems`), và **JSON schema chính thức của SigmaHQ** (`knowledge/sigma/sigma-detection-rule-schema.json`,
  kiểm bằng `sigma_schema.validate`). Image manager không có gói `jsonschema` nên `sigma_schema.py` tự diễn giải đúng
  các từ khóa schema dùng; test so kết quả với thư viện `jsonschema` khi có, và báo lỗi nếu schema mới dùng từ khóa lạ.

## Lớp 3 — Grounding bằng rule có sẵn

Kho tham chiếu: 16 rule Linux `process_creation` chép nguyên văn từ SigmaHQ (`knowledge/sigma_reference/`,
giấy phép DRL 1.1, xem `NOTICE.md`). Chúng **không** được nạp vào Detection Engine; chỉ dùng làm tham chiếu.
Rule nào dùng trường Agent không gửi bị loại khi nạp.

1. `find_reference(text)`: đếm số từ khóa (tiếng Việt và tiếng Anh, trong `index.yaml`) xuất hiện trong mô tả.
   Dùng rule có nhiều từ khóa khớp nhất nếu đạt `min_hits` (= 2). Không dùng embedding.
2. `reference_intent(rule)` dịch rule SigmaHQ sang các ô IR một cách cố định (bỏ khối `filter*`, modifier `|all`,
   `|re`; nhiều selection được gộp nên đây là điểm xuất phát gần đúng, không phải rule hoàn chỉnh).
3. IR của rule tham chiếu được đưa vào prompt; mô hình được yêu cầu **sửa IR đó**, không nghĩ từ đầu.
4. Giá trị mô hình giữ lại từ rule tham chiếu mà người dùng không viết ra **không được chấp nhận ngay**: chúng thành
   câu hỏi xác nhận (cùng định dạng câu hỏi cũ, có lựa chọn "Giữ tất cả gợi ý" / từng giá trị / "Không dùng gợi ý").
5. Ghi lại grounding: log `Rule Assistant grounding: SigmaHQ <id> (<file>), keywords [...]`, trường `grounding`
   trong trạng thái hội thoại và Decision Trace, và ghi chú `Grounding: SigmaHQ <id>` của rule được lưu.
6. Không có rule đủ giống: mô hình sinh IR mới, vẫn chỉ trong các ô IR (tức chỉ các trường Agent có).

## Lớp 4 — Validator cứng (code, không phải AI)

- `RuleIR`: sai kiểu, ô lạ, mã MITRE sai → câu hỏi "Ý định chưa hợp lệ…".
- `questions()`: thiếu nền tảng, tiến trình cha quá chung, điều kiện quá rộng, bị chính sách safe-process bỏ qua…
- `field_problems(rule)`: mọi trường trong `detection` phải thuộc
  `Image, ParentImage, CommandLine, ParentCommandLine, ProcessName, ParentProcessName, User`.
  Trường khác → `NEEDS_CLARIFICATION`: *"Trường X không có trong dữ liệu Agent gửi lên, vui lòng chọn trường khác
  trong danh sách: […]"*.
- `User` ánh xạ tới `username` mà Agent gửi (sửa trong `sigma_runtime.FIELD_ALIASES`).

`NEEDS_CLARIFICATION` vốn đã do code quyết định (không phải mô hình tự nhận ra); đợt này thêm kiểm tra RuleIR,
kiểm tra trường và câu hỏi xác nhận gợi ý, giữ nguyên định dạng `{slot, text, options, allow_text}` nên giao diện
không đổi.

## Đo chất lượng (Bước 5)

Script: `manager/tests/eval/rule_generator_eval.py`, bộ ví dụ: `rule_generator_cases.yaml` (15 ví dụ: web shell,
command injection, reverse shell netcat và python pty, tải payload, đánh cắp `/etc/shadow`, xóa lịch sử, cron,
usermod/setcap/SUID, đào coin, lateral movement qua ssh; brute force và XSS là ví dụ **phải bị từ chối**).

Mỗi ví dụ chạy đúng `run_turn` của hệ thống (trên SQLite tạm, không chạm database thật), trả lời câu hỏi làm rõ
theo kịch bản, rồi chạy rule bằng bộ khớp của Detection Engine (`sigma_runtime.matching_events`) trên log tấn công
và log bình thường của **mọi** ví dụ:

- TP, FP: số log tấn công / bình thường rule khớp; Precision = TP/(TP+FP)
- UniqueTP: log tấn công chỉ rule này bắt, các rule khác trong tập không bắt
- Score = 0.5 × (Precision + UniqueTP/(TP+FP))  (theo Bertiger 2025, CAMLIS)
- Recall(own): tỉ lệ log tấn công của chính ví dụ đó bị bắt

```
cd manager
.venv/bin/python -m tests.eval.rule_generator_eval                     # ngoại tuyến, mô hình giả lập
RUN_LIVE_AI_EVAL=1 .venv/bin/python -m tests.eval.rule_generator_eval --live --json ket_qua.json
```

Lưu ý khi đưa số vào báo cáo: chế độ **ngoại tuyến** dùng câu trả lời mô hình viết sẵn (`model_stub`), nên chỉ đo
phần code (grounding, kiểm tra, compiler, khớp rule); log thử do người viết tay, ít và dễ. Chất lượng của mô hình
thật chỉ thể hiện ở chế độ `--live`. Ví dụ có `known_issue` là lỗi đã biết được ghi lý do, không bị giấu.

## Ngoài phạm vi đợt này

- `command_line_not_contains` (cần `condition: selection and not filter` — Detection Engine hiện chỉ chạy một
  khối `selection`).
- Chuyển AI Harvest sang cách "mô hình chỉ điền IR" (Harvest vẫn cho mô hình viết đối tượng Sigma, có ràng buộc
  bằng JSON schema).
