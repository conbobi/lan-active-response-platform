# Kho rule tham chiếu (SigmaHQ) — nguồn và giấy phép

Các file `proc_creation_lnx_*.yml` trong thư mục này được sao chép **nguyên văn, không sửa** từ kho
SigmaHQ: https://github.com/SigmaHQ/sigma/tree/master/rules/linux/process_creation (tải ngày 2026-12-15).
Tác giả của từng rule ghi trong trường `author` của chính file đó.

Giấy phép: **Detection Rule License (DRL) 1.1** — https://github.com/SigmaHQ/Detection-Rule-License
(theo https://github.com/SigmaHQ/sigma/blob/master/LICENSE). Tóm tắt điều kiện của DRL 1.1:
- khi chia sẻ rule (kể cả bản đã sửa): giữ tên tác giả (trường `author`), đường dẫn tới rule, và ghi rõ rule
  theo giấy phép DRL kèm link giấy phép;
- khi dùng rule trên dữ liệu: thông báo sinh ra từ kết quả khớp rule phải giữ tên tác giả.

LARP tuân thủ như sau: các file ở đây giữ nguyên `author`, `id`, `references`. Rule do AI Rule Generator tạo
có tham chiếu tới một rule ở đây sẽ mang `related: [{id: <id SigmaHQ>, type: derived}]`, tên tác giả gốc trong
`author`, link rule gốc trong `references`, `license: DRL-1.1`, và ghi chú `Grounding: SigmaHQ <id>` trong kho rule.

Cách LARP dùng các rule này: **chỉ làm rule tham chiếu** cho AI Rule Generator (Bước 3 – grounding).
Chúng **không** được nạp vào Detection Engine. Giá trị lấy từ rule tham chiếu chỉ là gợi ý; người dùng
phải xác nhận từng giá trị trước khi nó vào rule.

`index.yaml` (do LARP viết, không thuộc SigmaHQ) liệt kê từ khóa tiếng Việt/tiếng Anh dùng để so khớp
mô tả của người dùng với từng rule.

Tiêu chí chọn 16 rule: logsource `linux/process_creation`; chỉ dùng trường Agent LARP có
(`Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`) với modifier `endswith`/`contains`;
liên quan tới kịch bản của LARP (web shell, reverse shell, tải payload, leo thang đặc quyền,
bám trụ bằng cron, xóa dấu vết, đào coin).
