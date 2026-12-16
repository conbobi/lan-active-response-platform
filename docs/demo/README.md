# Demo cây tiến trình tấn công (LARP EDR)

File [`process_tree_demo.html`](process_tree_demo.html) là một bản demo **độc lập, chạy ngoại tuyến** (không cần server, không cần mạng — đã nhúng sẵn `cytoscape` + `cytoscape-dagre`). Mở trực tiếp bằng trình duyệt:

```bash
xdg-open docs/demo/process_tree_demo.html      # Linux
# hoặc kéo-thả file vào trình duyệt
```

## Dùng khi bảo vệ

- **▶ Phát** — chạy lại chuỗi tấn công theo thời gian: từng tiến trình **được sinh ra** lần lượt, kèm mốc thời gian và mô tả ở góc trên.
- **⏭ Bước** — tua từng bước một (tiện khi vừa nói vừa chỉ).
- **↻ Lại** — quay về trạng thái ban đầu (chỉ còn các dịch vụ nền).
- Cuộn để phóng to/thu nhỏ, kéo nền để di chuyển, **chạm vào một node** để xem dòng lệnh đầy đủ, người dùng (root/www-data) và luật phát hiện đã gắn cờ.
- `#final` ở cuối URL hiện ngay toàn bộ cây (dùng để chụp ảnh).

## Kịch bản (dựng lại từ sự cố thật trong lab)

Hai chuỗi tấn công hội tụ trên cùng một máy:

1. **Xâm nhập ứng dụng web → reverse shell:**
   `apache2` → `sh` (tiêm lệnh qua `/ping`) → `python3 backdoor.py` (chạy file upload bằng root) → `bash` (reverse shell) → `id`, `whoami`.
2. **UnrealIRCd backdoor (KB2):**
   `ircd` → `dash` (sh) → `perl` (reverse shell → `192.168.0.1:4445`) → `id`.

Node đỏ (viền dày + quầng đỏ + biểu tượng cảnh báo) là tiến trình bị **luật phát hiện gắn cờ** (`web_spawned_shell`, `uploaded_file_execution`, `reverse_shell`, luật KB2 "Webshell Detection on Linux"). Cạnh đỏ cho thấy quan hệ **cha sinh con** dẫn tới tiến trình độc hại.

## Ảnh tĩnh (đưa vào báo cáo)

- [`../images/process_tree_demo.png`](../images/process_tree_demo.png) — toàn bộ cây tấn công.
- [`../images/process_graph_full.png`](../images/process_graph_full.png) — component `ProcessGraph` trong Dashboard (đủ nhánh).
- [`../images/process_graph_collapsed.png`](../images/process_graph_collapsed.png) — trạng thái thu gọn + vòng tiêu điểm (focus) màu xanh.

> Demo này dùng **cùng kiểu vẽ** với component thật `frontend/src/components/process/ProcessGraph.jsx` (trang Process và mini-tree trong chi tiết sự cố), nên hình ảnh khớp với sản phẩm chạy thật.
