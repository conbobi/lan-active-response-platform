"""Agent chọn đường tới Manager (nội bộ wss có kiểm tra chứng chỉ → không được thì công khai) và luôn bảo vệ cả hai
đường khỏi bị chặn nhầm. Máy chủ TLS trong các test là máy chủ thật dựng trên 127.0.0.1 với chứng chỉ sinh bằng openssl;
không có test nào tắt kiểm tra chứng chỉ (mã Agent không có đường nào làm việc đó)."""
import asyncio
import importlib.util
import shutil
import ssl
import subprocess
import sys
import time
from pathlib import Path

import pytest
import websockets

agent_dir = str(Path(__file__).resolve().parent)
if agent_dir not in sys.path:
    sys.path.insert(0, agent_dir)

import manager_path  # noqa: E402

if "agent" not in sys.modules:
    spec = importlib.util.spec_from_file_location("agent", Path(agent_dir) / "agent.py")
    agent = importlib.util.module_from_spec(spec)
    sys.modules["agent"] = agent
    spec.loader.exec_module(agent)
agent = sys.modules["agent"]

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="cần openssl để sinh chứng chỉ thử")
LAN_IP, PUBLIC_IP = "198.51.100.10", "203.0.113.200"     # TEST-NET: không phải địa chỉ của máy chạy test


# ── chứng chỉ thử ───────────────────────────────────────────────────────────────────────
def _openssl(*args, cwd):
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def make_ca(directory: Path, name="ca"):
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.crt",
             "-days", "2", "-subj", f"/CN=LARP test {name}",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
             cwd=directory)
    return directory / f"{name}.crt"


def make_server_cert(directory: Path, ca="ca", name="server", san="IP:127.0.0.1", days="2", expired=False):
    _openssl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{name}.key", "-out", f"{name}.csr",
             "-subj", "/CN=LARP test server", cwd=directory)
    (directory / f"{name}.ext").write_text(
        f"subjectAltName={san}\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n")
    if expired:      # "openssl x509 -req" không lùi ngày được trên OpenSSL 3.0 → dùng "openssl ca" với ngày cố định
        (directory / "index.txt").write_text("")
        (directory / "serial").write_text("1000\n")
        (directory / "newcerts").mkdir(exist_ok=True)
        (directory / "ca.cnf").write_text(
            "[ca]\ndefault_ca=CA_default\n[CA_default]\ndatabase=./index.txt\nnew_certs_dir=./newcerts\n"
            f"serial=./serial\ndefault_md=sha256\npolicy=policy_any\ncertificate=./{ca}.crt\nprivate_key=./{ca}.key\n"
            "[policy_any]\ncommonName=supplied\n")
        _openssl("ca", "-batch", "-config", "ca.cnf", "-notext", "-startdate", "20200101000000Z",
                 "-enddate", "20200102000000Z", "-in", f"{name}.csr", "-out", f"{name}.crt",
                 "-extfile", f"{name}.ext", cwd=directory)
    else:
        _openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.crt", "-CAkey", f"{ca}.key", "-CAcreateserial",
                 "-out", f"{name}.crt", "-extfile", f"{name}.ext", "-days", days, cwd=directory)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(directory / f"{name}.crt", directory / f"{name}.key")
    return context


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """Môi trường sạch: không token (đường công khai thử được bằng ws://), bộ chọn đường mới, log gom vào list."""
    for key in ("MANAGER_URL", "LAN_MANAGER_URL", "LARP_LAN_CA_FILE", "LARP_PROTECTED_CIDRS"):
        monkeypatch.delenv(key, raising=False)
    lines = []
    selector = manager_path.PathSelector("test-agent", log=lines.append)
    monkeypatch.setattr(agent, "PATHS", selector)
    monkeypatch.setattr(agent, "pending_command_acks", 0)
    return {"dir": tmp_path, "log": lines, "selector": selector, "env": monkeypatch}


async def _echo(ws):
    async for _ in ws:
        pass


async def _connect(lab, public_port):
    public = manager_path.with_agent_id(f"ws://127.0.0.1:{public_port}/ws/agent", "test-agent")
    ws, path = await agent.open_manager_connection(public, {})
    lab["selector"].connected(path)
    await ws.close()
    return path


def _port(server):
    return server.sockets[0].getsockname()[1]


# ── không cấu hình đường nội bộ: y như trước ────────────────────────────────────────────
def test_without_lan_url_there_is_only_the_public_path(lab):
    assert lab["selector"].enabled is False
    assert lab["selector"].candidates() == [("public", manager_path.DEFAULT_PUBLIC_URL)]
    lab["env"].setenv("MANAGER_URL", "wss://manager.example/ws/agent")
    assert agent._resolve_manager_url() == "wss://manager.example/ws/agent"
    assert lab["selector"].candidates() == [("public", "wss://manager.example/ws/agent")]
    assert manager_path.manager_urls() == ["wss://manager.example/ws/agent"]
    lab["selector"].connected("public")
    assert lab["log"] == []          # một đường thì không có dòng đổi đường nào


def test_manager_url_no_longer_overrides_the_lan_path(lab):
    lab["env"].setenv("MANAGER_URL", "wss://manager.example/ws/agent")
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    assert lab["selector"].candidates() == [("lan", f"wss://{LAN_IP}/ws/agent"),
                                            ("public", "wss://manager.example/ws/agent")]
    assert agent._resolve_manager_url() == "wss://manager.example/ws/agent"      # MANAGER_URL là đường công khai


# ── đường nội bộ chỉ dùng khi có wss + chứng chỉ gốc hợp lệ ─────────────────────────────
def test_lan_path_refused_with_the_exact_reason_when_misconfigured(lab):
    env, directory = lab["env"], lab["dir"]
    env.setenv("LAN_MANAGER_URL", f"ws://{LAN_IP}/ws/agent")
    with pytest.raises(manager_path.LanUnavailable, match="wss://"):
        manager_path.lan_ssl_context()
    env.setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    with pytest.raises(manager_path.LanUnavailable, match="LARP_LAN_CA_FILE"):
        manager_path.lan_ssl_context()
    env.setenv("LARP_LAN_CA_FILE", str(directory / "khong-co.crt"))
    with pytest.raises(manager_path.LanUnavailable, match="thiếu tệp chứng chỉ gốc"):
        manager_path.lan_ssl_context()
    (directory / "rac.crt").write_text("không phải chứng chỉ")
    env.setenv("LARP_LAN_CA_FILE", str(directory / "rac.crt"))
    with pytest.raises(manager_path.LanUnavailable, match="không đọc được chứng chỉ gốc"):
        manager_path.lan_ssl_context()


@needs_openssl
def test_lan_context_always_verifies_the_certificate_and_trusts_only_the_given_root(lab):
    ca = make_ca(lab["dir"])
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    lab["env"].setenv("LARP_LAN_CA_FILE", str(ca))
    context = manager_path.lan_ssl_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert len(context.get_ca_certs()) == 1          # chỉ chứng chỉ gốc nội bộ, không kèm kho của hệ điều hành
    source = Path(agent_dir, "manager_path.py").read_text() + Path(agent_dir, "agent.py").read_text()
    for forbidden in ("CERT_NONE", "check_hostname = False", "_create_unverified_context", "verify=False"):
        assert forbidden not in source


@needs_openssl
@pytest.mark.asyncio
async def test_lan_path_is_chosen_first_when_its_certificate_is_valid(lab):
    ca = make_ca(lab["dir"])
    tls = make_server_cert(lab["dir"])
    async with websockets.serve(_echo, "127.0.0.1", 0, ssl=tls) as lan, websockets.serve(_echo, "127.0.0.1", 0) as public:
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{_port(lan)}/ws/agent")
        lab["env"].setenv("LARP_LAN_CA_FILE", str(ca))
        assert await _connect(lab, _port(public)) == "lan"
    assert len(lab["log"]) == 1 and "chưa nối → nội bộ (LAN)" in lab["log"][0] and "lý do" in lab["log"][0]


@needs_openssl
@pytest.mark.asyncio
@pytest.mark.parametrize("case, expected", [
    ("other_ca", "unable to get local issuer certificate"),
    ("expired", "certificate has expired"),
    ("wrong_address", "IP address mismatch"),
])
async def test_bad_server_certificate_falls_back_to_public_and_logs_the_reason(lab, case, expected):
    ca = make_ca(lab["dir"])
    if case == "other_ca":
        make_ca(lab["dir"], "rogue")
        tls = make_server_cert(lab["dir"], ca="rogue")
    elif case == "expired":
        tls = make_server_cert(lab["dir"], expired=True)
    else:
        tls = make_server_cert(lab["dir"], san="IP:10.9.9.9")
    async with websockets.serve(_echo, "127.0.0.1", 0, ssl=tls) as lan, websockets.serve(_echo, "127.0.0.1", 0) as public:
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{_port(lan)}/ws/agent")
        lab["env"].setenv("LARP_LAN_CA_FILE", str(ca))
        assert await _connect(lab, _port(public)) == "public"
        assert await _connect(lab, _port(public)) == "public"       # lượt sau: cùng lý do, không ghi thêm dòng
    refusals = [line for line in lab["log"] if "không dùng đường nội bộ" in line]
    assert len(refusals) == 1 and expected in refusals[0] and "chứng chỉ máy chủ không qua kiểm tra" in refusals[0]
    assert sum("đổi đường" in line for line in lab["log"]) == 1


@needs_openssl
@pytest.mark.asyncio
async def test_missing_root_certificate_uses_public_without_touching_the_lan_port(lab):
    make_ca(lab["dir"])
    tls = make_server_cert(lab["dir"])
    seen = []

    async def lan_handler(ws):
        seen.append(1)

    async with websockets.serve(lan_handler, "127.0.0.1", 0, ssl=tls) as lan, \
            websockets.serve(_echo, "127.0.0.1", 0) as public:
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{_port(lan)}/ws/agent")
        lab["env"].setenv("LARP_LAN_CA_FILE", str(lab["dir"] / "mat-roi.crt"))
        assert await _connect(lab, _port(public)) == "public"
    assert seen == [] and "thiếu tệp chứng chỉ gốc" in lab["log"][0]


@needs_openssl
@pytest.mark.asyncio
async def test_port_open_but_manager_not_answering_counts_as_failure(lab):
    """Mô phỏng Manager của máy chủ bị cổng gác vai trò giữ (máy AWS đang là chính): Nginx còn nghe nhưng trả 502.
    Agent phải rơi về đường công khai ngay trong lượt nối đó, và phép thử định kỳ cũng phải coi là chưa dùng được."""
    ca = make_ca(lab["dir"])
    tls = make_server_cert(lab["dir"])

    def bad_gateway(connection, request):
        return connection.respond(503 if request.path == "/health" else 502, "upstream down\n")

    async with websockets.serve(_echo, "127.0.0.1", 0, ssl=tls, process_request=bad_gateway) as lan, \
            websockets.serve(_echo, "127.0.0.1", 0) as public:
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{_port(lan)}/ws/agent")
        lab["env"].setenv("LARP_LAN_CA_FILE", str(ca))
        started = time.monotonic()
        assert await _connect(lab, _port(public)) == "public"
        assert time.monotonic() - started < 3
        with pytest.raises(manager_path.LanUnavailable, match="HTTP 503"):
            await asyncio.to_thread(manager_path.probe_lan)
    assert "Manager không trả lời (HTTP 502)" in lab["log"][0]


@pytest.mark.asyncio
async def test_silent_lan_port_gives_up_within_the_time_limit_and_refused_port_is_immediate(lab, tmp_path):
    lab["env"].setattr(manager_path, "LAN_OPEN_TIMEOUT", 0.6)
    ca = tmp_path / "ca.crt"
    if shutil.which("openssl") is None:
        pytest.skip("cần openssl")
    make_ca(tmp_path)
    lab["env"].setenv("LARP_LAN_CA_FILE", str(ca))

    writers = []

    async def silent(reader, writer):        # nhận TCP rồi im lặng: không bắt tay TLS
        writers.append(writer)

    hang = await asyncio.start_server(silent, "127.0.0.1", 0)
    async with websockets.serve(_echo, "127.0.0.1", 0) as public:
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{_port(hang)}/ws/agent")
        started = time.monotonic()
        assert await _connect(lab, _port(public)) == "public"
        assert 0.5 < time.monotonic() - started < 2.5
        assert "chưa xong bắt tay TLS" in lab["log"][0]
        closed_port = _port(hang)
        hang.close()
        for writer in writers:
            writer.close()
        lab["env"].setenv("LAN_MANAGER_URL", f"wss://127.0.0.1:{closed_port}/ws/agent")
        started = time.monotonic()
        assert await _connect(lab, _port(public)) == "public"
        assert time.monotonic() - started < 0.5
    assert any("từ chối kết nối" in line for line in lab["log"])


# ── quay về đường nội bộ ────────────────────────────────────────────────────────────────
def test_two_consecutive_good_probes_are_needed_and_a_failure_resets_the_count(lab):
    selector = lab["selector"]
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    selector.connected("public")
    assert selector.probe_result(True) is False
    assert selector.probe_result(False, "cổng nội bộ từ chối kết nối") is False
    assert selector.probe_result(True) is False
    assert selector.probe_result(True) is True
    selector.request_switch()
    assert selector.take_switch() is True and selector.take_switch() is False     # bỏ chu kỳ lùi đúng một lần
    selector.connected("lan")
    assert "công khai (Cloudflare) → nội bộ (LAN)" in lab["log"][-1] and "2 lần thử liên tiếp" in lab["log"][-1]
    selector.lan_failed("cổng nội bộ từ chối kết nối")
    selector.connected("public")
    assert "nội bộ (LAN) → công khai (Cloudflare)" in lab["log"][-1] and "từ chối kết nối" in lab["log"][-1]


class _FakeSocket:
    def __init__(self):
        self.closed = None

    async def close(self, code=1000, reason=""):
        self.closed = (code, reason)


@pytest.mark.asyncio
async def test_switch_back_waits_until_no_command_is_awaiting_its_ack(lab):
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    lab["env"].setattr(manager_path, "PROBE_INTERVAL", 0.01)
    probes = []
    lab["env"].setattr(manager_path, "probe_lan", lambda: probes.append(1))
    lab["env"].setattr(agent, "NETWORK", None)
    lab["selector"].connected("public")
    agent.pending_command_acks = 1                  # một lệnh đã nhận, chưa gửi COMMAND_ACK
    socket_ = _FakeSocket()
    task = asyncio.create_task(agent.lan_return_task(socket_))
    await asyncio.sleep(0.8)
    assert len(probes) == 2 and socket_.closed is None and not task.done()      # đủ điều kiện nhưng chưa chuyển
    agent.pending_command_acks = 0
    with pytest.raises(agent.PathSwitch):
        await asyncio.wait_for(task, 2)
    assert socket_.closed == (1000, "switch to LAN path")
    assert lab["selector"].take_switch() is True


@pytest.mark.asyncio
async def test_pending_ack_counter_covers_every_command_and_returns_to_zero(lab):
    seen = []

    async def fake_execute(websocket, cmd):
        seen.append(agent.pending_command_acks)
        if cmd["command_id"] == "b":
            raise RuntimeError("boom")
        return {"status": "success"}

    async def fake_send(websocket, message):
        seen.append(("ack", agent.pending_command_acks))

    lab["env"].setattr(agent, "execute_command", fake_execute)
    lab["env"].setattr(agent, "send_ws_json_and_wait", fake_send)
    await agent.run_pending_commands(None, [{"command_id": "a"}])
    assert seen == [1, ("ack", 1)] and agent.pending_command_acks == 0
    with pytest.raises(RuntimeError):
        await agent.run_pending_commands(None, [{"command_id": "a"}, {"command_id": "b"}, {"command_id": "c"}])
    assert agent.pending_command_acks == 0
