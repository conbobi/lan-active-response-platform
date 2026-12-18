# LAB ONLY - INTENTIONALLY VULNERABLE
# /opt/larp-agent/vulnerable_web/app.py

from flask import (
    Flask,
    request,
    session,
    redirect,
    render_template_string,
    url_for,
)

import os
import json
import uuid
import ipaddress
import logging
import sqlite3
import subprocess
import hashlib
import threading
from datetime import datetime, timezone

# ============================================================
# FLASK CONFIGURATION
# ============================================================

app = Flask(__name__)
app.secret_key = os.getenv("FLASK_SECRET_KEY", "insecure_key_123")

BASE_DIR = os.getenv("VULNERABLE_WEB_DIR", os.path.dirname(os.path.abspath(__file__)))
UPLOAD_DIR = os.getenv("VULNERABLE_UPLOAD_DIR", "/tmp/uploads")
DB_PATH = os.getenv("VULNERABLE_DB_PATH", "/tmp/users.db")
DEMO_ADMIN_PASS = os.getenv("DEMO_ADMIN_PASS", "admin123")

for target_dir in (UPLOAD_DIR, BASE_DIR, "/var/log/vulnerable_web"):
    try:
        os.makedirs(target_dir, exist_ok=True)
    except OSError:
        pass


def _unique_paths(paths):
    seen = set()
    result = []
    for p in paths:
        rp = os.path.realpath(p)
        if rp not in seen:
            seen.add(rp)
            result.append(p)
    return result


# Log file targets monitored by LARP Agent (auth_monitor.py & web_log_monitor.py)
AUTH_LOG_PATHS = _unique_paths([
    os.path.join(BASE_DIR, "auth.log"),
    "/var/log/vulnerable_web/auth.log",
    "/tmp/web_auth.log",
])

ACCESS_LOG_PATHS = _unique_paths([
    os.path.join(BASE_DIR, "access.log"),
    "/var/log/vulnerable_web/access.log",
    "/tmp/web_access.log",
])

# ============================================================
# LARP WEB AUTHENTICATION & ACCESS LOGGING
# ============================================================

auth_logger = logging.getLogger("larp_web_auth")
auth_logger.setLevel(logging.INFO)
auth_logger.propagate = False

access_logger = logging.getLogger("larp_web_access")
access_logger.setLevel(logging.INFO)
access_logger.propagate = False

_formatter = logging.Formatter("%(message)s")


def _attach_file_handlers(logger_obj, paths):
    if logger_obj.handlers:
        return
    for log_p in paths:
        try:
            os.makedirs(os.path.dirname(log_p), exist_ok=True)
            handler = logging.FileHandler(log_p, encoding="utf-8")
            handler.setFormatter(_formatter)
            logger_obj.addHandler(handler)
            try:
                os.chmod(log_p, 0o666)
            except OSError:
                pass
        except OSError:
            pass


_attach_file_handlers(auth_logger, AUTH_LOG_PATHS)
_attach_file_handlers(access_logger, ACCESS_LOG_PATHS)


def get_client_ip():
    cf_ip = request.headers.get("CF-Connecting-IP", "").strip()
    if cf_ip:
        try:
            return (str(ipaddress.ip_address(cf_ip)), "cloudflare")
        except ValueError:
            pass

    xff = request.headers.get("X-Forwarded-For", "").strip()
    if xff:
        client = xff.split(",")[0].strip()
        try:
            return (str(ipaddress.ip_address(client)), "x_forwarded_for")
        except ValueError:
            pass

    remote_ip = request.remote_addr or "unknown"
    return (remote_ip, "remote_addr")


@app.before_request
def assign_request_id():
    request._larp_req_id = uuid.uuid4().hex


@app.after_request
def log_http_access_telemetry(response):
    try:
        client_ip, ip_source = get_client_ip()
        full_path = request.full_path if request.query_string else request.path
        entry = {
            "client_ip": client_ip,
            "ip_source": ip_source,
            "method": request.method,
            "path": full_path,
            "status_code": response.status_code,
            "user_agent": request.headers.get("User-Agent", ""),
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "host": request.host,
            "service": "flask_web",
            "request_id": getattr(request, "_larp_req_id", uuid.uuid4().hex),
        }
        access_logger.info(json.dumps(entry, ensure_ascii=False))
    except Exception:
        pass
    return response


def write_auth_event(status, username, http_status, credential_match, error_type=None):
    client_ip, ip_source = get_client_ip()
    safe_username = str(username or "").strip()[:128] or "unknown"
    event = {
        "status": status,
        "event_type": "WEB_AUTH_" + status.upper(),
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "timestamp_source": "application",
        "auth_method": "password",
        "username": safe_username,
        "source_ip": client_ip,
        "client_ip": client_ip,
        "ip_source": ip_source,
        "service": "flask_web",
        "method": request.method,
        "path": request.path,
        "http_status": http_status,
        "user_agent": request.headers.get("User-Agent", ""),
        "request_id": getattr(request, "_larp_req_id", uuid.uuid4().hex),
        "credential_match": bool(credential_match),
    }
    if error_type:
        event["error_type"] = error_type
    auth_logger.info(json.dumps(event, ensure_ascii=False))


def write_lab_event(event_type, details=None):
    client_ip, ip_source = get_client_ip()
    event = {
        "event_type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source_ip": client_ip,
        "ip_source": ip_source,
        "username": session.get("user"),
        "service": "flask_web",
        "request_id": getattr(request, "_larp_req_id", uuid.uuid4().hex),
        "details": details or {},
    }
    auth_logger.info(json.dumps(event, ensure_ascii=False))


# ============================================================
# DATABASE
# ============================================================

def init_db():
    conn = sqlite3.connect(DB_PATH)
    try:
        c = conn.cursor()
        c.execute(
            "CREATE TABLE IF NOT EXISTS users ("
            "id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)"
        )
        c.execute("DELETE FROM users")
        admin_hash = hashlib.md5(DEMO_ADMIN_PASS.encode("utf-8")).hexdigest()
        guest_hash = hashlib.md5(b"guest").hexdigest()
        c.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("admin", admin_hash, "admin"),
        )
        c.execute(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            ("guest", guest_hash, "user"),
        )
        conn.commit()
    finally:
        conn.close()


def _list_uploaded_files():
    items = []
    try:
        for name in sorted(os.listdir(UPLOAD_DIR)):
            full_path = os.path.join(UPLOAD_DIR, name)
            if os.path.isfile(full_path):
                try:
                    size_bytes = os.path.getsize(full_path)
                except OSError:
                    size_bytes = 0
                items.append({
                    "name": name,
                    "path": full_path,
                    "size": size_bytes,
                })
    except OSError:
        pass
    return items


# ============================================================
# HTML TEMPLATES (PROJECTOR-FRIENDLY VIETNAMESE UI)
# ============================================================

LOGIN_TEMPLATE = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>Cổng quản trị nội bộ — LARP Corp</title>
  <style>
    body { margin:0; font-family: Arial, Helvetica, sans-serif; background:#0f172a; color:#f8fafc;
           display:flex; align-items:center; justify-content:center; min-height:100vh; }
    .card { width:100%; max-width:440px; background:#1e293b; border:1px solid #334155;
            border-radius:12px; padding:32px; box-shadow:0 20px 40px rgba(0,0,0,0.45); }
    .badge { display:inline-block; background:#1d4ed8; color:#eff6ff; font-size:13px;
             font-weight:bold; padding:4px 10px; border-radius:999px; margin-bottom:12px; }
    h1 { margin:0 0 8px 0; font-size:24px; }
    .sub { margin:0 0 24px 0; color:#cbd5e1; font-size:15px; }
    label { display:block; font-size:15px; font-weight:bold; margin-bottom:6px; color:#e2e8f0; }
    input { width:100%; box-sizing:border-box; padding:12px 14px; font-size:16px; border-radius:8px;
            border:1px solid #475569; background:#0f172a; color:#f8fafc; margin-bottom:16px; }
    button { width:100%; padding:13px; font-size:16px; font-weight:bold; border:none;
             border-radius:8px; background:#2563eb; color:#ffffff; cursor:pointer; }
    button:hover { background:#1d4ed8; }
    .err { background:#7f1d1d; border:1px solid #ef4444; color:#fecaca; padding:12px 14px;
           border-radius:8px; margin-bottom:18px; font-size:15px; font-weight:bold; }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">LARP CORP · LAB NỘI BỘ</div>
    <h1>Cổng quản trị nội bộ</h1>
    <p class="sub">Đăng nhập để truy cập hệ thống quản lý tệp và chẩn đoán mạng.</p>
    {% if error %}
      <div class="err">{{ error }}</div>
    {% endif %}
    <form method="POST" action="/login">
      <label for="username">Tên đăng nhập</label>
      <input id="username" name="username" placeholder="Nhập tên đăng nhập" autocomplete="username" required>
      <label for="password">Mật khẩu</label>
      <input id="password" name="password" type="password" placeholder="Nhập mật khẩu" autocomplete="current-password" required>
      <button type="submit">Đăng nhập</button>
    </form>
  </div>
</body>
</html>"""

DASHBOARD_TEMPLATE = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8">
  <title>Bảng điều khiển — Cổng quản trị nội bộ</title>
  <style>
    body { margin:0; font-family: Arial, Helvetica, sans-serif; background:#0f172a; color:#f8fafc; padding:28px; }
    .container { max-width:960px; margin:0 auto; }
    .topbar { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px;
              background:#1e293b; border:1px solid #334155; border-radius:12px; padding:18px 24px; margin-bottom:24px; }
    .title { font-size:22px; font-weight:bold; }
    .meta { color:#cbd5e1; font-size:15px; margin-top:4px; }
    .logout { background:#dc2626; color:#fff; text-decoration:none; padding:10px 16px; border-radius:8px; font-weight:bold; font-size:15px; }
    .grid { display:grid; grid-template-columns:1fr; gap:22px; }
    .panel { background:#1e293b; border:1px solid #334155; border-radius:12px; padding:22px 24px; }
    h2 { margin:0 0 12px 0; font-size:19px; color:#93c5fd; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
    input[type="text"], input[type="file"] {
      flex:1; min-width:240px; padding:11px 14px; font-size:16px; border-radius:8px;
      border:1px solid #475569; background:#0f172a; color:#f8fafc;
    }
    button { padding:11px 18px; font-size:15px; font-weight:bold; border:none; border-radius:8px;
             background:#2563eb; color:#fff; cursor:pointer; }
    button.copy-btn { background:#047857; padding:6px 12px; font-size:13px; }
    .notice { background:#064e3b; border:1px solid #34d399; color:#d1fae5; padding:12px 14px;
              border-radius:8px; margin-bottom:16px; font-size:15px; }
    .notice.warn { background:#7f1d1d; border-color:#f87171; color:#fecaca; }
    table { width:100%; border-collapse:collapse; margin-top:14px; font-size:15px; }
    th, td { text-align:left; padding:10px 12px; border-bottom:1px solid #334155; }
    th { color:#94a3b8; font-size:13px; text-transform:uppercase; }
    code { background:#0f172a; padding:3px 7px; border-radius:5px; color:#38bdf8; font-size:14px; }
    pre { background:#020617; border:1px solid #334155; color:#4ade80; padding:16px; border-radius:8px;
          font-size:15px; line-height:1.5; overflow-x:auto; white-space:pre-wrap; margin-top:14px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="topbar">
      <div>
        <div class="title">Cổng quản trị nội bộ — LARP Corp</div>
        <div class="meta">Tài khoản: <b>{{ user }}</b> · Quyền: <b>{{ role }}</b> · PID Web: <code>{{ web_pid }}</code></div>
      </div>
      <a class="logout" href="/logout">Đăng xuất</a>
    </div>

    {% if notice %}
      <div class="notice {{ 'warn' if notice_error else '' }}">{{ notice }}</div>
    {% endif %}

    <div class="grid">
      <div class="panel">
        <h2>1. Tải tệp lên hệ thống (POST /upload)</h2>
        <form action="/upload" method="POST" enctype="multipart/form-data" class="row">
          <input type="file" name="file" required>
          <button type="submit">Tải tệp lên</button>
        </form>
        {% if uploaded_files %}
          <table>
            <thead>
              <tr><th>Tên tệp</th><th>Đường dẫn trên máy nạn nhân</th><th>Kích thước</th><th>Thao tác</th></tr>
            </thead>
            <tbody>
              {% for item in uploaded_files %}
                <tr>
                  <td>{{ item.name }}</td>
                  <td><code>{{ item.path }}</code></td>
                  <td>{{ item.size }} B</td>
                  <td><button type="button" class="copy-btn" data-path="{{ item.path }}" onclick="copyText(this)">Sao chép đường dẫn</button></td>
                </tr>
              {% endfor %}
            </tbody>
          </table>
        {% else %}
          <p class="meta" style="margin-top:12px;">Chưa có tệp nào trong <code>{{ upload_dir }}</code>.</p>
        {% endif %}
      </div>

      <div class="panel">
        <h2>2. Kiểm tra kết nối mạng (GET /ping?ip=...)</h2>
        <form action="/ping" method="GET" class="row">
          <input type="text" name="ip" placeholder="Nhập địa chỉ IP cần kiểm tra" value="{{ ping_ip }}">
          <button type="submit">Kiểm tra kết nối</button>
        </form>
        {% if ping_output is not none %}
          <pre>{{ ping_output }}</pre>
        {% endif %}
      </div>
    </div>
  </div>
  <script>
    function copyText(btn) {
      var val = btn.getAttribute("data-path") || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(function() {
          btn.textContent = "Đã sao chép";
          setTimeout(function() { btn.textContent = "Sao chép đường dẫn"; }, 1500);
        });
      } else {
        var el = document.createElement("textarea");
        el.value = val;
        document.body.appendChild(el);
        el.select();
        document.execCommand("copy");
        document.body.removeChild(el);
        btn.textContent = "Đã sao chép";
        setTimeout(function() { btn.textContent = "Sao chép đường dẫn"; }, 1500);
      }
    }
  </script>
</body>
</html>"""


# ============================================================
# ROUTES
# ============================================================

@app.route("/")
def index():
    if "user" in session:
        return redirect("/dashboard")
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    error = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        password_hash = hashlib.md5(password.encode("utf-8")).hexdigest()
        # INTENTIONALLY VULNERABLE TO SQL INJECTION (LAB ONLY)
        query = "SELECT * FROM users WHERE username='{0}' AND password='{1}'".format(
            username, password_hash
        )
        try:
            conn = sqlite3.connect(DB_PATH)
            try:
                c = conn.cursor()
                c.execute(query)
                user = c.fetchone()
            finally:
                conn.close()
            if user:
                write_auth_event("success", user[1], 302, True)
                session["user"] = user[1]
                session["role"] = user[3]
                return redirect("/dashboard")
            write_auth_event("failed", username, 200, False)
            error = "Sai tài khoản hoặc mật khẩu"
        except Exception as exc:
            write_auth_event("error", username, 200, False, error_type=type(exc).__name__)
            error = "Sai tài khoản hoặc mật khẩu"

    return render_template_string(LOGIN_TEMPLATE, error=error)


def _render_dashboard(notice=None, notice_error=False, ping_ip="127.0.0.1", ping_output=None):
    return render_template_string(
        DASHBOARD_TEMPLATE,
        user=session.get("user"),
        role=session.get("role"),
        web_pid=os.getpid(),
        upload_dir=UPLOAD_DIR,
        uploaded_files=_list_uploaded_files(),
        notice=notice,
        notice_error=notice_error,
        ping_ip=ping_ip,
        ping_output=ping_output,
    )


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/login")
    uploaded_msg = request.args.get("uploaded")
    notice = "Đã tải tệp lên thành công: {0}".format(uploaded_msg) if uploaded_msg else None
    return _render_dashboard(notice=notice)


@app.route("/upload", methods=["POST"])
def upload():
    if "user" not in session:
        return redirect("/login")
    uploaded = request.files.get("file")
    if not uploaded or not uploaded.filename:
        return _render_dashboard(notice="Vui lòng chọn tệp hợp lệ để tải lên.", notice_error=True), 400

    filename = os.path.basename(uploaded.filename)
    if not filename:
        return _render_dashboard(notice="Tên tệp không hợp lệ.", notice_error=True), 400

    os.makedirs(UPLOAD_DIR, exist_ok=True)
    filepath = os.path.join(UPLOAD_DIR, filename)
    uploaded.save(filepath)
    write_lab_event("WEB_FILE_UPLOADED", {"filename": filename, "path": filepath})
    return redirect(url_for("dashboard", uploaded=filepath))


def _spawn_command_keep_lineage(cmd):
    """Run cmd as a direct child of this Flask process without detaching session."""
    proc = subprocess.Popen(
        cmd,
        shell=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    chunks = []
    lock = threading.Lock()
    done_event = threading.Event()

    def _drain_stream(stream):
        try:
            fd = stream.fileno()
            while True:
                data = os.read(fd, 4096)
                if not data:
                    break
                text = data.decode("utf-8", errors="replace")
                with lock:
                    chunks.append(text)
        except Exception:
            pass

    def _wait_process():
        try:
            proc.wait()
        finally:
            done_event.set()

    t_out = threading.Thread(target=_drain_stream, args=(proc.stdout,))
    t_err = threading.Thread(target=_drain_stream, args=(proc.stderr,))
    t_wait = threading.Thread(target=_wait_process)
    t_out.daemon = True
    t_err.daemon = True
    t_wait.daemon = True
    t_out.start()
    t_err.start()
    t_wait.start()

    finished = done_event.wait(timeout=1.8)
    if finished:
        t_out.join(timeout=0.5)
        t_err.join(timeout=0.5)

    with lock:
        output_text = "".join(chunks)

    if not finished:
        suffix = "\n[Tiến trình con PID={0} vẫn đang chạy dưới Flask PID={1}]".format(
            proc.pid, os.getpid()
        )
        output_text = (output_text + suffix).strip()

    return output_text


@app.route("/ping")
def ping():
    if "user" not in session:
        return redirect("/login")
    ip = request.args.get("ip", "127.0.0.1")
    # INTENTIONALLY VULNERABLE TO COMMAND INJECTION (LAB ONLY)
    cmd = "ping -c 1 {0}".format(ip)
    output_text = _spawn_command_keep_lineage(cmd)
    return _render_dashboard(ping_ip=ip, ping_output=output_text)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


if __name__ == "__main__":
    init_db()
    flask_host = os.getenv("FLASK_HOST", "0.0.0.0")
    flask_port = int(os.getenv("FLASK_PORT", "5000"))
    print("[*] Starting Vulnerable Web App on {0}:{1}...".format(flask_host, flask_port), flush=True)
    app.run(host=flask_host, port=flask_port, debug=False)
