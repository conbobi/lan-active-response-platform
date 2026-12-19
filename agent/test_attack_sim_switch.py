"""Công tắc mô phỏng tấn công phía Agent: lệnh syn_flood bị bỏ qua khi tắt."""
import asyncio

from commands.syn_flood import SynFloodCommand


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_syn_flood_refused_when_flag_off(monkeypatch):
    monkeypatch.delenv("LARP_ATTACK_SIM", raising=False)
    result = _run(SynFloodCommand().execute({"target_ip": "192.0.2.1"}, None))
    assert result["status"] == "refused"


def test_syn_flood_refused_when_flag_zero(monkeypatch):
    monkeypatch.setenv("LARP_ATTACK_SIM", "0")
    result = _run(SynFloodCommand().execute({"target_ip": "192.0.2.1"}, None))
    assert result["status"] == "refused"


def test_syn_flood_runs_when_flag_on(monkeypatch):
    monkeypatch.setenv("LARP_ATTACK_SIM", "1")
    calls = {}

    def fake_run(cmd, **kwargs):
        calls["cmd"] = cmd
        return None

    monkeypatch.setattr("commands.syn_flood.subprocess.run", fake_run)
    result = _run(SynFloodCommand().execute({"target_ip": "192.0.2.1", "target_port": 80, "duration": 2}, None))
    assert result["status"] == "success"
    assert "hping3" in calls["cmd"]  # chỉ chạy khi cờ bật
