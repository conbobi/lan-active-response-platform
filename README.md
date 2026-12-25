<div align="center">

# 🛡️ LARP — LAN Active Response Platform

**Nền tảng EDR mã nguồn mở cho doanh nghiệp vừa và nhỏ: giám sát máy trạm thời gian thực, phát hiện tấn công, phân tích bằng AI chạy cục bộ và phản ứng có thể hoàn tác.**

*An open-source, self-hosted EDR for small teams: real-time endpoint telemetry, attack-chain detection, local AI analysis and reversible response.*

![FastAPI](https://img.shields.io/badge/backend-FastAPI-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/frontend-React%2019-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/db-PostgreSQL%2016-4169E1?logo=postgresql&logoColor=white)
![Ollama](https://img.shields.io/badge/AI-Ollama%20(local)-000000?logo=ollama&logoColor=white)
![Docker](https://img.shields.io/badge/deploy-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)

[Bắt đầu nhanh](#-bắt-đầu-nhanh) · [Kiến trúc](#-kiến-trúc) · [Dựng lab](#-dựng-lab-demo) · [Kịch bản demo](#-kịch-bản-demo) · [Đóng góp](#-đóng-góp)

<img src="image/02-dashboard.png" alt="LARP SOC Dashboard" width="900">

</div>

---

## ✨ Vì sao chọn LARP?

Các EDR thương mại đắt và đóng. Công cụ mở thường chỉ làm một phần: thu log, *hoặc* phát hiện, *hoặc* phản ứng. LARP gộp cả vòng **thu thập → phát hiện → phân tích → phản ứng → hoàn tác** vào một hệ thống bạn tự chạy được bằng `docker compose`.

| | |
|---|---|
| 🔎 **Bằng chứng trước, kết luận sau** | Mỗi cảnh báo gắn với evidence ID: tiến trình (PID, cha, UID), socket, request HTTP, log đăng nhập. Điểm rủi ro do luật tất định tính, không do AI "đoán". |
| 🧠 **Dữ liệu sự cố không rời máy** | Phân tích và hỏi–đáp sự cố chạy bằng mô hình cục bộ trên Ollama; phần lớn câu trả lời do mã tính thẳng từ bằng chứng. Chỉ trợ lý tra cứu CVE dùng mô hình đám mây, và chỉ gửi câu hỏi cùng dữ liệu CVE công khai. Mọi câu trả lời của AI đều qua bộ kiểm chứng bằng mã. |
| 🔗 **Ghép chuỗi tấn công** | Nhiều giai đoạn của một cuộc xâm nhập web được ghép thành **một** sự cố có dòng thời gian, thay vì hàng chục cảnh báo rời rạc. |
| ↩️ **Phản ứng an toàn, hoàn tác được** | Chặn IP (nftables), kill tiến trình (khớp PID + thời điểm khởi chạy), cách ly file, cô lập máy. Mỗi hành động đều có duyệt, biên nhận và rollback. |
| 🧩 **Quét lỗ hổng không cần exploit** | Đối chiếu package và phần mềm trên máy với OSV, NVD và CISA KEV. Phân biệt rõ "chỉ khớp phiên bản" và "đã xác minh điều kiện". |
| 🐧 **Agent chạy cả trên máy cũ** | Một lệnh cài agent trên Ubuntu 14.04 tới bản mới nhất, Debian, RHEL, Arch, Alpine (systemd, Upstart, OpenRC, SysV). |

---

## 📸 Giao diện

| Tổng quan SOC | Hồ sơ sự cố — chuỗi xâm nhập web |
|---|---|
| ![Dashboard](image/02-dashboard.png) | ![Web compromise](image/05-incident-web-compromise.png) |
| **Danh sách sự cố** | **Sự cố brute force, kèm kiểm soát truy cập** |
| ![Incidents](image/04-incidents.png) | ![Brute force](image/06-incident-bruteforce.png) |
| **Máy trạm (Endpoints)** | **Cây tiến trình — truy nguyên gốc** |
| ![Agents](image/03-agents.png) | ![Process tree](image/07-process-tree.png) |
| **Đánh giá lỗ hổng CVE theo từng máy** | **AI SOC Studio: rule, Threat Memory, MITRE** |
| ![CVE](image/10-cve-monitoring.png) | ![AI dashboard](image/11-ai-dashboard.png) |
| **AI Rule Generator: mô tả bằng lời → Sigma rule** | **Lịch sử phản ứng và hoàn tác** |
| ![AI rule](image/12-ai-rule-generator.png) | ![Actions](image/16-actions.png) |
| **Chế độ phản ứng và ngưỡng rủi ro** | **Đăng nhập (JWT + HttpOnly cookie)** |
| ![Settings](image/17-settings.png) | ![Login](image/01-login.png) |

<details>
<summary>Xem thêm: luồng mạng, tra cứu IoC, bộ luật phát hiện, chính sách phản ứng, chặn đang hiệu lực</summary>

| | |
|---|---|
| ![Network](image/08-network.png) | ![Threat intel](image/09-threat-intel.png) |
| ![Detection rules](image/13-detection-rules.png) | ![Policies](image/14-policies.png) |
| ![Access control](image/15-access-control.png) | |

</details>

---

## 🏗️ Kiến trúc

```mermaid
flowchart LR
    subgraph EP["🖥️ Máy được bảo vệ (Linux)"]
        A["LARP Agent<br/>tiến trình · socket · FIM<br/>auth log · web log · DNS<br/>package & phần mềm"]
        X["Bộ thực thi<br/>nftables · kill · quarantine · isolate"]
    end

    subgraph MG["☁️ LARP Manager (Docker Compose)"]
        WS["WebSocket /ws/agent"]
        DE["Detection Engine<br/>~20 risk rules · Sigma<br/>ghép chuỗi tấn công · ML"]
        AI["AI Analyst<br/>Ollama · Foundation-Sec-8B<br/>+ bộ kiểm chứng"]
        VI["Vuln Intelligence<br/>OSV · NVD · CISA KEV"]
        RP["Response Engine<br/>policy · duyệt · rollback"]
        DB[("PostgreSQL")]
        API["REST /api/v1 · /ws/dashboard"]
    end

    UI["🧑‍💻 SOC Dashboard<br/>React + Nginx"]

    A -- "telemetry (WSS)" --> WS --> DE --> DB
    DE --> AI
    DE --> RP
    VI --> DB
    RP -- "lệnh đã duyệt" --> WS -- "COMMAND" --> X
    X -- "biên nhận" --> WS
    DB --> API --> UI
    UI -- "duyệt / hoàn tác" --> API --> RP
```

| Thành phần | Vai trò | Thư mục |
|---|---|---|
| **Agent** | Thu thập telemetry, thực thi lệnh phản ứng đã duyệt. Chỉ chạy lệnh có tên trong danh sách cố định, không bao giờ chạy script tùy ý từ Manager hay AI. | [`agent/`](agent/) |
| **Manager** | FastAPI + WebSocket: nhận dữ liệu, chấm điểm rủi ro, tạo sự cố, điều phối AI và phản ứng. | [`manager/`](manager/) |
| **Dashboard** | React 19 + Vite, phục vụ qua Nginx (proxy `/api` và `/ws`). | [`frontend/`](frontend/) |
| **AI** | Ollama chạy model GGUF cục bộ, dùng cho triage, trả lời câu hỏi về sự cố, sinh rule. | [`models/`](models/) |
| **Lab** | Web app cố ý có lỗi để demo an toàn. | [`agent/vulnerable_web/`](agent/vulnerable_web/) |

Muốn đọc sâu hơn, xem [Cơ chế AI và Decision Trace](docs/kien-truc/AI_REASONING_ORCHESTRATOR.md), [CVE Intelligence](docs/kien-truc/CVE_INTELLIGENCE.md), [Năng lực Agent](docs/kien-truc/AGENT_CAPABILITIES.md) và [Bản đồ mã nguồn](docs/kien-truc/CODE_MAP.md).

---

## 🚀 Bắt đầu nhanh

### Yêu cầu

| | Tối thiểu | Khuyến nghị |
|---|---|---|
| Máy Manager | 4 CPU, 8 GB RAM, 30 GB đĩa | 8+ CPU, 16 GB RAM (model AI chạy trên CPU) |
| Phần mềm | Docker + Docker Compose v2, Git | |
| Máy được giám sát | Linux bất kỳ, quyền root | |

### 1. Clone và cấu hình

```bash
git clone <URL-repo-của-bạn>/larp.git
cd larp
cp .env.example .env
```

Mở `.env` và đặt tối thiểu:

```bash
# Khóa ký JWT cho Dashboard (bắt buộc, >= 32 ký tự)
JWT_SECRET_KEY=$(python3 -c "import secrets; print(secrets.token_urlsafe(48))")
# Địa chỉ bạn mở Dashboard
CORS_ALLOWED_ORIGINS=http://localhost
```

> `CLOUDFLARE_TUNNEL_TOKEN` chỉ cần khi muốn public Dashboard qua Cloudflare Tunnel. Chạy trong LAN thì bỏ qua.

### 2. Chạy Manager, Dashboard và AI

```bash
docker compose up -d --build db manager ollama frontend
docker compose ps            # chờ manager ở trạng thái (healthy)
```

### 3. Tạo tài khoản quản trị

```bash
docker compose exec manager python -m app.cli auth create-admin --username admin
# nhập mật khẩu hai lần
```

Mở **http://localhost** và đăng nhập. Swagger API ở **http://localhost:8005/docs**.

### 4. Nạp model AI (tùy chọn nhưng nên có)

Tải bản GGUF `Foundation-Sec-8B-Reasoning.Q5_K_M.gguf` (Cisco Foundation AI, trên Hugging Face) vào thư mục `models/`, rồi:

```bash
docker compose exec ollama ollama create sec-q5 -f /models/Modelfile.q5
```

Chưa có model thì LARP vẫn phát hiện và phản ứng bình thường. Phần phân tích AI tự chuyển sang kết luận theo luật và ghi rõ "không phải AI".

### 5. Cài Agent lên máy cần giám sát

Trên máy Linux cần bảo vệ:

```bash
git clone <URL-repo-của-bạn>/larp.git ~/larp
cd ~/larp
sudo mkdir -p /etc/larp-agent
echo "MANAGER_URL=ws://<IP-máy-Manager>/ws/agent" | sudo tee /etc/larp-agent/network.env
sudo bash vps_up.sh
```

[`vps_up.sh`](vps_up.sh) tự nhận diện bản phân phối và hệ thống init. Nếu máy không có Python 3.9 trở lên (ví dụ Ubuntu 14.04), nó cài một bản Python 3.12 di động đã kiểm SHA-256. Sau khoảng một phút, máy mới hiện trong **Endpoints**.

> Dùng `wss://` khi Manager có HTTPS. Đặt `LARP_SKIP_WEB=1` nếu không muốn chạy web app lab trên máy đó.

---

## 🧪 Dựng lab demo

Nên dùng **ít nhất hai máy ảo khác nhau**: một máy tấn công và một máy nạn nhân. Nếu tấn công từ chính máy nạn nhân, nguồn tấn công là `127.0.0.1`; hệ thống cố ý không chặn loopback nên phần phản ứng sẽ không chạy.

```mermaid
flowchart LR
    ATK["🥷 VM tấn công<br/>Kali Linux<br/>(không cài Agent)"]
    VIC["🎯 VM nạn nhân<br/>Linux + LARP Agent<br/>web lab :5000"]
    MS3["🎯 Metasploitable3<br/>Ubuntu 14.04 + LARP Agent<br/>nhiều dịch vụ cũ"]
    MGR["🛡️ Manager + Dashboard"]
    ATK -- "tấn công qua mạng" --> VIC
    ATK -- "tấn công qua mạng" --> MS3
    VIC -- "telemetry" --> MGR
    MS3 -- "telemetry" --> MGR
    MGR -- "lệnh phản ứng đã duyệt" --> VIC
```

Các bước:
1. Đặt tất cả VM vào **cùng một mạng ảo** (VMware: cùng VMnet NAT hoặc Host-only; VirtualBox: cùng NAT Network hoặc Host-only).
2. Cài Agent lên máy nạn nhân theo [bước 5](#5-cài-agent-lên-máy-cần-giám-sát). Web lab tự chạy ở cổng `5000`.
3. *(Tùy chọn)* Dựng [Metasploitable3](https://github.com/rapid7/metasploitable3) bản Ubuntu 14.04 và cài Agent lên đó. Đây là máy cũ nhiều lỗ hổng thật, rất hợp để demo quét CVE.
4. Từ VM tấn công, kiểm tra kết nối: `curl -I http://<IP-nạn-nhân>:5000/login` phải trả `200`.

---

## 🎬 Kịch bản demo

> ⚠️ Chỉ chạy trên máy bạn sở hữu hoặc được phép kiểm thử. Web lab và Metasploitable3 **cố ý có lỗ hổng** — không đưa ra Internet.

Các kịch bản dưới đây dùng những công cụ kiểm thử xâm nhập phổ biến từ **VM tấn công** nhắm vào **IP máy nạn nhân** (không phải `127.0.0.1`). Các bước thao tác chi tiết và kết quả mong đợi nằm trong [**runbook demo SOC**](docs/bao-ve/SOC_DEMO_RUNBOOK.md).

| # | Kịch bản | Công cụ tiêu biểu | Bạn sẽ thấy trên Dashboard |
|---|---|---|---|
| 1 | **Trinh sát** | `nmap` | Cảnh báo quét cổng, kèm IP nguồn |
| 2 | **Dò mật khẩu** | `hydra` | Sự cố *Authentication brute force* (MITRE T1110), gom theo dịch vụ, IP và tài khoản |
| 3 | **Dò SQLi → chặn IP** | `sqlmap` | Sự cố SQLi với User-Agent công cụ; trợ lý AI đề xuất chặn IP; duyệt rồi **gỡ chặn** để hoàn tác |
| 4 | **Chuỗi xâm nhập web** | khai thác web lab | **Một** sự cố *Web Application Compromise* có dòng thời gian từ web sinh shell tới kết nối ra ngoài; đề xuất kill tiến trình hoặc cô lập |
| 5 | **Quét lỗ hổng CVE** | nút trên Dashboard | Hàng nghìn CVE của Metasploitable3, đánh dấu CVE trong CISA KEV; phần mềm xác minh theo bằng chứng, không chỉ theo phiên bản |
| 6 | **Mô phỏng hành vi mã độc** | [`attacks/malware_sim/`](attacks/malware_sim/) | Lần lượt kích hoạt C2 beaconing, credential dumping, sửa file hàng loạt, living-off-the-land, lateral movement… (script không gây hại) |
| 7 | **Tạo rule bằng lời nói** | AI Rule Harvest | AI trích ý, hỏi lại khi thiếu, rồi bộ biên dịch cố định sinh Sigma rule; Agent B kiểm định trên dữ liệu có nhãn |

Để chạy nhanh loạt mô phỏng ở kịch bản 6, trên máy nạn nhân:

```bash
cd ~/larp/attacks/malware_sim
sudo bash run_all_tests.sh
```

---

## 🧰 Công nghệ

**Backend:** Python 3.12 · FastAPI · SQLAlchemy 2 (async) · Pydantic v2 · asyncpg · Uvicorn · WebSockets
**Frontend:** React 19 · Vite · Chart.js · React Router · Axios · react-force-graph-3d
**Dữ liệu & AI:** PostgreSQL 16 · Ollama (Foundation-Sec-8B GGUF) · OSV / NVD / CISA KEV
**Triển khai:** Docker · Docker Compose · Cloudflare Tunnel (tùy chọn)
**Kiểm thử:** pytest · pytest-asyncio · httpx · Playwright

---

## ✅ Kiểm thử

```bash
# Backend (Manager)
cd manager && python -m pytest

# Agent
cd agent && python -m pytest

# Giao diện (cần build frontend trước)
cd frontend && npm run build && python tests/vuln_assessment_browser.py
```

---

## 📚 Tài liệu

| Tài liệu | Nội dung |
|---|---|
| [docs/README.md](docs/README.md) | **Mục lục toàn bộ tài liệu** (vận hành, kiến trúc, bảo vệ, báo cáo) |
| [USER_GUIDE.md](USER_GUIDE.md) | Hướng dẫn sử dụng chi tiết (tiếng Việt) |
| [docs/van-hanh/MANAGER_DU_PHONG.md](docs/van-hanh/MANAGER_DU_PHONG.md) | Máy dự phòng trên AWS: sao chép, chuyển máy, trả về |
| [docs/van-hanh/TELEGRAM_BOT.md](docs/van-hanh/TELEGRAM_BOT.md) | Cảnh báo và ứng phó qua Telegram |
| [docs/bao-ve/DEMO_HOI_DONG.md](docs/bao-ve/DEMO_HOI_DONG.md) | Kịch bản demo hiện hành |
| [docs/bao-ve/SOC_DEMO_RUNBOOK.md](docs/bao-ve/SOC_DEMO_RUNBOOK.md) | Các bước demo end-to-end và kết quả mong đợi |
| [docs/kien-truc/AI_REASONING_ORCHESTRATOR.md](docs/kien-truc/AI_REASONING_ORCHESTRATOR.md) | Cơ chế AI, Decision Trace, bộ kiểm chứng |
| [docs/kien-truc/CVE_INTELLIGENCE.md](docs/kien-truc/CVE_INTELLIGENCE.md) | Đối chiếu lỗ hổng và mức xác nhận |
| [docs/kien-truc/AGENT_CAPABILITIES.md](docs/kien-truc/AGENT_CAPABILITIES.md) | Năng lực Agent và mô hình quyền |
| [docs/kien-truc/CODE_MAP.md](docs/kien-truc/CODE_MAP.md) | Bản đồ mã nguồn |

---

## 🤝 Đóng góp

Rất hoan nghênh đóng góp — thêm luật phát hiện, mở rộng Agent cho nền tảng mới, cải thiện giao diện hay tài liệu.

1. Fork repo và tạo nhánh: `git checkout -b feature/ten-tinh-nang`.
2. Chạy test trước khi gửi (`pytest` ở `manager/` và `agent/`).
3. Mở Pull Request mô tả rõ thay đổi và cách kiểm thử.

Gặp lỗi hay có ý tưởng? Hãy mở Issue.

---

## ⚠️ Lưu ý an toàn

- LARP là công cụ **phòng thủ**. Web lab, Metasploitable3 và các script mô phỏng chỉ dùng trong môi trường cô lập bạn sở hữu.
- Chỉ kiểm thử xâm nhập trên hệ thống bạn được phép.
- Agent hiện chạy bằng quyền root; một vài công cụ demo (ví dụ `syn_flood`) nên gỡ khỏi bản dùng thật. Xem [docs/kien-truc/AGENT_CAPABILITIES.md](docs/kien-truc/AGENT_CAPABILITIES.md).

---

<div align="center">

**LARP — LAN Active Response Platform** · Đồ án tốt nghiệp · Giấy phép MIT

Nếu dự án hữu ích, hãy cho một ⭐ để ủng hộ.

</div>
