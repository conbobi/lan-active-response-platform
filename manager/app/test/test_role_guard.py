"""Cổng gác vai trò (app/role_guard.py): máy nào được chạy Manager.

Điều quan trọng nhất: hai máy không bao giờ cùng nhận mình là chính, và mất mạng không tự gây chuyển máy.
"""
from __future__ import annotations

import asyncio
import sys

import pytest

from app import role_guard as rg


# ── Máy chính (ask-peer) ────────────────────────────────────────────────────────────────────────────────

def test_main_runs_when_the_standby_is_a_replica():
    d = rg.decide("ask-peer", "primary", "standby", promoted=False, alone_ok=False)
    assert d.start and d.code == "peer_is_standby"


def test_main_does_not_run_when_aws_is_already_primary():
    d = rg.decide("ask-peer", "primary", "primary", promoted=False, alone_ok=False)
    assert not d.start and d.code == "peer_is_primary"


def test_a_human_override_never_beats_a_peer_that_says_it_is_primary():
    d = rg.decide("ask-peer", "primary", "primary", promoted=True, alone_ok=True)
    assert not d.start and d.code == "peer_is_primary"


def test_main_does_not_run_when_it_cannot_ask_and_nobody_confirmed():
    d = rg.decide("ask-peer", "primary", "unreachable", promoted=False, alone_ok=False)
    assert not d.start and d.code == "peer_unreachable"


def test_main_runs_alone_only_after_a_human_confirmed():
    d = rg.decide("ask-peer", "primary", "unreachable", promoted=False, alone_ok=True)
    assert d.start and d.code == "human_override"


def test_with_no_standby_configured_the_system_runs_as_before():
    d = rg.decide("ask-peer", "primary", "none", promoted=False, alone_ok=False)
    assert d.start and d.code == "no_peer_configured"


@pytest.mark.parametrize("peer", ["standby", "primary", "unreachable", "none"])
def test_manager_never_runs_on_a_read_only_replica(peer):
    for mode in ("ask-peer", "promoted-marker"):
        d = rg.decide(mode, "standby", peer, promoted=True, alone_ok=True)
        assert not d.start and d.code == "local_is_standby"


def test_manager_waits_while_the_local_database_is_down():
    assert rg.decide("ask-peer", "down", "standby", False, False).code == "local_db_down"


# ── Máy AWS (promoted-marker) ───────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("peer", ["standby", "primary", "unreachable", "none"])
def test_standby_never_promotes_itself_whatever_the_network_says(peer):
    d = rg.decide("promoted-marker", "primary", peer, promoted=False, alone_ok=True)
    assert not d.start and d.code == "not_promoted"


def test_standby_runs_only_after_a_human_ran_the_switch_script():
    d = rg.decide("promoted-marker", "primary", "none", promoted=True, alone_ok=False)
    assert d.start and d.code == "promoted_by_human"


def test_unknown_mode_fails_closed():
    assert not rg.decide("auto", "primary", "standby", True, True).start


# ── Manager đang chạy: khi nào bị dừng ──────────────────────────────────────────────────────────────────

def test_a_network_blip_does_not_stop_a_running_manager():
    assert not rg.should_fence(rg.decide("ask-peer", "primary", "unreachable", False, False))
    assert not rg.should_fence(rg.decide("ask-peer", "down", "standby", False, False))


def test_a_running_manager_is_stopped_once_the_other_machine_is_primary():
    assert rg.should_fence(rg.decide("ask-peer", "primary", "primary", False, True))


def test_the_standby_manager_is_stopped_when_the_promotion_mark_is_removed():
    assert rg.should_fence(rg.decide("promoted-marker", "primary", "none", False, False))


def test_every_decision_has_a_plain_message():
    for code in rg.START_CODES | rg.FENCE_CODES | {"peer_unreachable", "local_db_down", "bad_mode"}:
        assert code in rg.MESSAGES and len(rg.MESSAGES[code]) > 20


# ── Dấu xác nhận trên đĩa ───────────────────────────────────────────────────────────────────────────────

def test_the_alone_override_expires_when_the_machine_reboots(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setattr(rg, "boot_id", lambda: "boot-A")
    assert not rg.alone_override_valid()                     # no file
    (tmp_path / "allow_alone").write_text("boot-A 2026-12-25T10:00:00 admin\n")
    assert rg.alone_override_valid()
    monkeypatch.setattr(rg, "boot_id", lambda: "boot-B")     # the machine was restarted
    assert not rg.alone_override_valid()
    monkeypatch.setattr(rg, "boot_id", lambda: "")           # cannot tell which boot this is → not valid
    assert not rg.alone_override_valid()


def test_promotion_mark_and_status_file(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "123:SECRET")
    assert not rg.promoted_marker_present()
    (tmp_path / "promoted").write_text("2026-12-25T10:00:00 nguoi-chay=admin\n")
    assert rg.promoted_marker_present()
    rg.write_status("holding", rg.Decision(False, "peer_is_primary"), "primary", "primary", 0.0)
    text = (tmp_path / "status.json").read_text(encoding="utf-8")
    assert '"state": "holding"' in text and "peer_is_primary" in text and "SECRET" not in text


def test_guard_is_off_by_default_and_then_just_starts_uvicorn(monkeypatch):
    monkeypatch.delenv("ROLE_GUARD_ENABLED", raising=False)
    assert not rg.enabled()
    ran = {}
    monkeypatch.setattr(rg.os, "execvp", lambda prog, argv: ran.update(prog=prog, argv=argv))
    monkeypatch.setattr(rg, "enabled", lambda: False)
    monkeypatch.setattr(rg.asyncio, "run", lambda coro: (coro.close(), 0)[1])
    monkeypatch.setattr(sys, "exit", lambda code=0: None)
    rg.main()
    assert ran["prog"] == "uvicorn" and ran["argv"][:2] == ["uvicorn", "app.main:app"]


# ── Vòng giữ / chạy / dừng, với uvicorn giả ─────────────────────────────────────────────────────────────

class FakeChild:
    def __init__(self):
        self.returncode, self.terminated = None, False

    def poll(self):
        return self.returncode

    def terminate(self):
        self.terminated, self.returncode = True, -15

    def kill(self):
        self.returncode = -9

    def wait(self, timeout=None):
        return self.returncode


async def test_holds_then_starts_then_fences_when_the_peer_becomes_primary(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("ROLE_GUARD_MODE", "ask-peer")
    monkeypatch.setenv("PEER_TAILSCALE_IP", "100.64.0.9")
    peer_answers = iter(["unreachable", "unreachable", "standby", "standby", "primary"])
    last = {"peer": "primary"}

    async def fake_peer():
        last["peer"] = next(peer_answers, last["peer"])
        return last["peer"]

    async def fake_local():
        return "primary"

    children, alerts = [], []
    monkeypatch.setattr(rg, "peer_role", fake_peer)
    monkeypatch.setattr(rg, "local_role", fake_local)
    monkeypatch.setattr(rg, "notify", alerts.append)
    monkeypatch.setattr(rg.subprocess, "Popen", lambda cmd: children.append(FakeChild()) or children[-1])

    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    for _ in range(300):
        await asyncio.sleep(0.01)
        if children and children[0].terminated:
            break
    assert len(children) == 1 and children[0].terminated          # started once, then stopped by the guard
    assert any("Không hỏi được" in a for a in alerts)              # told the admin while it was holding
    assert any("Dừng Manager" in a and "ĐANG LÀ MÁY CHÍNH" in a for a in alerts)
    await asyncio.sleep(0.05)
    assert len(children) == 1                                     # and it does not start again while the peer is primary
    assert '"state": "holding"' in (tmp_path / "status.json").read_text(encoding="utf-8")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_a_blip_while_running_keeps_the_manager_up(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("ROLE_GUARD_MODE", "ask-peer")
    answers = iter(["standby"] + ["unreachable"] * 1000)

    async def fake_peer():
        return next(answers)

    async def fake_local():
        return "primary"

    children = []
    monkeypatch.setattr(rg, "peer_role", fake_peer)
    monkeypatch.setattr(rg, "local_role", fake_local)
    monkeypatch.setattr(rg, "notify", lambda text: None)
    monkeypatch.setattr(rg.subprocess, "Popen", lambda cmd: children.append(FakeChild()) or children[-1])

    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    await asyncio.sleep(0.3)
    assert len(children) == 1 and not children[0].terminated
    assert '"state": "running"' in (tmp_path / "status.json").read_text(encoding="utf-8")
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


# ── Cờ ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE: máy chính tự chạy lại khi không hỏi được máy dự phòng ────────────

ON, OFF = "on", ""


def _resolve(monkeypatch, flag, mode, local, peer, *, promoted=False, override=False):
    """Đi đúng đường mã thật: đọc cờ từ môi trường → alone_ok → decide()."""
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", flag)
    return rg.resolve(mode, local, peer, promoted, override, rg.alone_policy_enabled(mode))


def test_flag_is_off_by_default_and_only_a_clear_yes_turns_it_on(monkeypatch):
    monkeypatch.delenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", raising=False)
    assert not rg.alone_policy_enabled("ask-peer")
    for value in ("", "0", "off", "false", "no", "maybe"):
        monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", value)
        assert not rg.alone_policy_enabled("ask-peer"), value
    for value in ("1", "on", "ON", "true", "yes"):
        monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", value)
        assert rg.alone_policy_enabled("ask-peer"), value


def test_flag_off_and_peer_unreachable_still_holds_exactly_as_before(monkeypatch):
    d = _resolve(monkeypatch, OFF, "ask-peer", "primary", "unreachable")
    assert not d.start and d.code == "peer_unreachable"
    assert not rg.should_fence(d)                       # và vẫn không làm dừng một Manager đang chạy


def test_flag_on_and_peer_unreachable_lets_the_main_machine_run_with_its_own_code(monkeypatch):
    d = _resolve(monkeypatch, ON, "ask-peer", "primary", "unreachable")
    assert d.start and d.code == "alone_by_policy"
    assert "alone_by_policy" in rg.START_CODES and "alone_by_policy" not in rg.FENCE_CODES
    assert "không hỏi được AWS" in d.message and "tự dừng nếu thấy AWS là máy chính" in d.message


def test_flag_on_never_beats_a_peer_that_says_it_is_primary(monkeypatch):
    d = _resolve(monkeypatch, ON, "ask-peer", "primary", "primary")
    assert not d.start and d.code == "peer_is_primary"
    assert rg.should_fence(d)                           # Manager đang chạy vẫn bị dừng, bất kể cờ
    d = _resolve(monkeypatch, ON, "ask-peer", "primary", "primary", override=True)
    assert not d.start and rg.should_fence(d)


@pytest.mark.parametrize("peer", ["standby", "primary", "unreachable", "none"])
def test_flag_on_changes_nothing_on_the_standby_machine(monkeypatch, peer):
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", ON)
    assert not rg.alone_policy_enabled("promoted-marker")
    d = _resolve(monkeypatch, ON, "promoted-marker", "primary", peer)
    assert not d.start and d.code == "not_promoted"     # máy AWS chỉ chạy khi có dấu chuyển máy
    d = _resolve(monkeypatch, ON, "promoted-marker", "primary", peer, promoted=True)
    assert d.start and d.code == "promoted_by_human"


@pytest.mark.parametrize("peer", ["standby", "primary", "unreachable", "none"])
def test_flag_on_and_local_replica_still_holds(monkeypatch, peer):
    d = _resolve(monkeypatch, ON, "ask-peer", "standby", peer)
    assert not d.start and d.code == "local_is_standby"


def test_flag_on_keeps_every_other_branch_and_the_hand_written_mark(monkeypatch):
    assert _resolve(monkeypatch, ON, "ask-peer", "primary", "standby").code == "peer_is_standby"
    assert _resolve(monkeypatch, ON, "ask-peer", "primary", "none").code == "no_peer_configured"
    assert _resolve(monkeypatch, ON, "ask-peer", "down", "unreachable").code == "local_db_down"
    assert _resolve(monkeypatch, ON, "auto", "primary", "unreachable").code == "bad_mode"
    # có lời xác nhận tay của lần bật máy này thì vẫn ghi là human_override, có cờ hay không
    assert _resolve(monkeypatch, ON, "ask-peer", "primary", "unreachable", override=True).code == "human_override"
    assert _resolve(monkeypatch, OFF, "ask-peer", "primary", "unreachable", override=True).code == "human_override"


def _fake_world(monkeypatch, tmp_path, peer_answers, mode="ask-peer"):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    monkeypatch.setenv("ROLE_GUARD_MODE", mode)
    monkeypatch.setenv("PEER_TAILSCALE_IP", "100.64.0.9")
    monkeypatch.setenv("ROLE_GUARD_ALONE_CONFIRM_SECONDS", "0.05")
    answers, last, asked = iter(peer_answers), {"peer": "unreachable"}, []

    async def fake_peer():
        last["peer"] = next(answers, last["peer"])
        asked.append(last["peer"])
        return last["peer"]

    async def fake_local():
        return "primary"

    children, alerts = [], []
    monkeypatch.setattr(rg, "peer_role", fake_peer)
    monkeypatch.setattr(rg, "local_role", fake_local)
    monkeypatch.setattr(rg, "notify", alerts.append)
    monkeypatch.setattr(rg.subprocess, "Popen", lambda cmd: children.append(FakeChild()) or children[-1])
    real_confirm = rg.confirm_unreachable
    monkeypatch.setattr(rg, "confirm_unreachable", lambda wait, step=0.01: real_confirm(wait, step))
    return children, alerts, asked


async def _stop(task):
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_flag_on_restart_with_the_peer_off_starts_alone_and_tells_the_admin_once(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", ON)
    children, alerts, asked = _fake_world(monkeypatch, tmp_path, ["unreachable"] * 1000)
    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    await asyncio.sleep(0.4)
    assert len(children) == 1 and not children[0].terminated      # tự chạy, không cần dấu tay, và không tự dừng
    assert alerts == [rg.MESSAGES["alone_by_policy"]]             # đúng MỘT tin, không có tin "CHƯA chạy" nào
    assert len(asked) >= 3                                        # đã hỏi lại trước khi kết luận là không hỏi được
    status = (tmp_path / "status.json").read_text(encoding="utf-8")
    assert '"state": "running"' in status and '"code": "alone_by_policy"' in status
    await _stop(task)


async def test_flag_on_but_the_peer_answers_primary_during_the_recheck_so_it_never_starts(tmp_path, monkeypatch):
    """Vừa bật máy, lần hỏi đầu hỏng (Tailscale chưa lên); lần hỏi lại thấy AWS là máy chính → KHÔNG chạy."""
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", ON)
    children, alerts, _ = _fake_world(monkeypatch, tmp_path, ["unreachable", "primary"])
    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    await asyncio.sleep(0.3)
    assert children == []
    assert alerts and all("ĐANG LÀ MÁY CHÍNH" in a for a in alerts)
    assert '"code": "peer_is_primary"' in (tmp_path / "status.json").read_text(encoding="utf-8")
    await _stop(task)


async def test_flag_on_running_alone_is_fenced_as_soon_as_the_peer_is_seen_as_primary(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", ON)
    children, alerts, _ = _fake_world(monkeypatch, tmp_path, ["unreachable"] * 12 + ["primary"])
    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    for _ in range(300):
        await asyncio.sleep(0.01)
        if children and children[0].terminated:
            break
    assert len(children) == 1 and children[0].terminated          # đã chạy một mình, rồi bị dừng
    assert alerts[0] == rg.MESSAGES["alone_by_policy"]
    assert any("Dừng Manager" in a and "ĐANG LÀ MÁY CHÍNH" in a for a in alerts)
    await asyncio.sleep(0.05)
    assert len(children) == 1                                     # và không chạy lại khi AWS còn là máy chính
    await _stop(task)


async def test_flag_off_restart_with_the_peer_off_holds_and_never_rechecks_early(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", OFF)
    children, alerts, _ = _fake_world(monkeypatch, tmp_path, ["unreachable"] * 1000)
    confirmed = []
    monkeypatch.setattr(rg, "confirm_unreachable", lambda *a, **k: confirmed.append(a) or _never())
    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    await asyncio.sleep(0.2)
    assert children == [] and confirmed == []                     # cờ tắt: không chạy, không đi đường mã mới
    assert alerts == [rg.MESSAGES["peer_unreachable"]]
    assert '"code": "peer_unreachable"' in (tmp_path / "status.json").read_text(encoding="utf-8")
    await _stop(task)


async def _never():
    raise AssertionError("không được gọi khi cờ tắt")


async def test_flag_on_does_nothing_for_the_standby_machine_without_the_promotion_mark(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE", ON)
    children, alerts, asked = _fake_world(monkeypatch, tmp_path, ["unreachable"] * 1000, mode="promoted-marker")
    task = asyncio.ensure_future(rg.run_and_watch(0.01))
    await asyncio.sleep(0.2)
    assert children == [] and asked == []                         # máy AWS không hỏi ai và không tự chạy
    assert '"code": "not_promoted"' in (tmp_path / "status.json").read_text(encoding="utf-8")
    await _stop(task)


def test_three_guards_on_one_machine_send_the_alone_message_once(tmp_path, monkeypatch):
    monkeypatch.setenv("ROLE_DIR", str(tmp_path))
    text = rg.MESSAGES["alone_by_policy"]
    assert [rg.first_to_notify(text) for _ in range(3)] == [True, False, False]


def test_the_flag_reaches_only_the_main_machine():
    from pathlib import Path
    root = Path(__file__).resolve().parents[3]
    base = (root / "docker-compose.yml").read_text()
    assert "\n      - ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE " in base         # chuyển từ .env của máy chính vào container
    standby = (root / "docker-compose.standby.yml").read_text()
    assert "\n      - ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=off\n" in standby  # máy AWS: đặt cứng là tắt
    push = (root / "scripts/standby/day_sang_aws.sh").read_text()
    assert '"ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE"' in push                  # không bao giờ chép sang .env máy AWS
    example = (root / ".env.example").read_text()
    assert "\n# ROLE_GUARD_ALONE_IF_PEER_UNREACHABLE=on" in example          # mặc định: không đặt = tắt
