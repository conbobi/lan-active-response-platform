"""Cổng gác PostgreSQL trên Tailscale (scripts/standby/tcp_gate.py): chỉ máy bên kia được đi qua."""
import asyncio
import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parents[3] / "scripts" / "standby" / "tcp_gate.py"
_spec = importlib.util.spec_from_file_location("tcp_gate", _PATH)
gate_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate_mod)


def test_allow_list_takes_single_addresses_only():
    assert gate_mod.parse_allow("100.64.0.9, 100.64.0.10") == frozenset({"100.64.0.9", "100.64.0.10"})
    assert gate_mod.parse_allow("100.64.0.0/10") == frozenset()          # a whole range is never accepted
    assert gate_mod.parse_allow("") == frozenset()
    assert gate_mod.is_allowed("100.64.0.9", frozenset({"100.64.0.9"}))
    assert not gate_mod.is_allowed("100.64.0.8", frozenset({"100.64.0.9"}))
    assert not gate_mod.is_allowed("", frozenset({"100.64.0.9"}))


async def _echo_upstream():
    async def handle(reader, writer):
        writer.write(b"pg:" + await reader.read(100))
        await writer.drain()
        writer.close()
    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


async def _through_gate(allowed):
    upstream, port = await _echo_upstream()
    gate = gate_mod.Gate(frozenset(allowed), "127.0.0.1", port)
    front = await asyncio.start_server(gate.handle, "127.0.0.1", 0)
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", front.sockets[0].getsockname()[1])
        try:
            writer.write(b"hello")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(100), timeout=3)
        except ConnectionError:              # the gate hung up on us: nothing came back
            data = b""
        writer.close()
        return data, gate
    finally:
        front.close()
        upstream.close()


@pytest.mark.asyncio
async def test_the_allowed_peer_reaches_postgres():
    data, gate = await _through_gate({"127.0.0.1"})
    assert data == b"pg:hello"
    assert (gate.accepted, gate.rejected) == (1, 0)


@pytest.mark.asyncio
async def test_any_other_source_is_dropped_before_postgres_sees_it():
    data, gate = await _through_gate({"100.64.0.9"})
    assert data == b""                       # closed without a byte from PostgreSQL
    assert (gate.accepted, gate.rejected) == (0, 1)


def test_the_gate_refuses_to_listen_on_every_address(monkeypatch):
    monkeypatch.setenv("GATE_BIND", "0.0.0.0")
    monkeypatch.setenv("GATE_ALLOW", "100.64.0.9")
    with pytest.raises(SystemExit) as exc:
        gate_mod.main()
    assert "0.0.0.0" in str(exc.value)
