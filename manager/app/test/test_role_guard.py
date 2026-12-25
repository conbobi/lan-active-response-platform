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
