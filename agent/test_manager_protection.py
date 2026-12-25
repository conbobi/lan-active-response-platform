"""Không bao giờ chặn nhầm đường về Manager: chặn IP, cô lập máy, bảo vệ SYN và phần UFW phải bảo vệ CẢ HAI đường
(công khai qua Cloudflare và nội bộ qua LAN_MANAGER_URL) cùng lúc, bất kể Agent đang đi đường nào."""
import sys
from pathlib import Path

import pytest

agent_dir = str(Path(__file__).resolve().parent)
if agent_dir not in sys.path:
    sys.path.insert(0, agent_dir)

import ip_blocklist as ib  # noqa: E402
import manager_path  # noqa: E402
from network_sources import CollectionError  # noqa: E402

LAN_IP, PUBLIC_IP = "198.51.100.10", "203.0.113.200"     # TEST-NET: không phải địa chỉ của máy chạy test


@pytest.fixture
def lab(monkeypatch):
    for key in ("MANAGER_URL", "LAN_MANAGER_URL", "LARP_LAN_CA_FILE", "LARP_PROTECTED_CIDRS"):
        monkeypatch.delenv(key, raising=False)
    return {"env": monkeypatch}


# ── không bao giờ chặn nhầm đường về Manager: cả hai đường, ở cả hai trạng thái đường ───
def _resolver(host, port, *args, **kwargs):
    table = {"edr.example": [PUBLIC_IP, "203.0.113.201"], LAN_IP: [LAN_IP]}
    if host not in table:
        raise OSError("name not known")
    return [(2, 1, 6, "", (address, port)) for address in table[host]]


@pytest.fixture
def two_paths(lab):
    lab["env"].setenv("MANAGER_URL", "wss://edr.example/ws/agent")
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    lab["env"].setattr(manager_path.socket, "getaddrinfo", _resolver)
    return lab


def _nft(*args, **kwargs):
    from test_ip_blocklist import FakeNft
    return FakeNft()(*args, **kwargs)


@pytest.mark.parametrize("peer", [(LAN_IP, 443), (PUBLIC_IP, 443), None], ids=["đang ở LAN", "đang ở công khai", "chưa nối"])
@pytest.mark.parametrize("target", [LAN_IP, PUBLIC_IP, "203.0.113.201"])
def test_blocklist_refuses_both_manager_paths_whatever_path_is_in_use(two_paths, peer, target):
    blocklist = ib.Blocklist(runner=_nft, manager_url="wss://edr.example/ws/agent", websocket_peer=peer,
                             probe=lambda: {"reachable": True}, backend="nftables")
    from test_ip_blocklist import FakeNft
    blocklist.run = nft = FakeNft()
    reason = blocklist.refusal(target)
    assert reason and "Manager" in reason
    assert blocklist.block("a" * 32, target)["code"] == "PROTECTED_TARGET"
    assert nft.rules == []          # không rule nào được thêm


def test_blocklist_still_protects_the_lan_path_when_the_public_name_does_not_resolve(two_paths):
    two_paths["env"].setenv("MANAGER_URL", "wss://khong-phan-giai.example/ws/agent")      # mất Internet
    blocklist = ib.Blocklist(runner=_nft, manager_url="wss://khong-phan-giai.example/ws/agent",
                             probe=lambda: {"reachable": True}, backend="nftables")
    assert "đường nội bộ" in blocklist.refusal(LAN_IP)


def test_management_probe_passes_when_only_the_lan_path_is_reachable(two_paths):
    calls = []

    def fake_connect(address, timeout=None):
        calls.append(address)
        if address[0] != LAN_IP:
            raise OSError("network unreachable")

        class _Closed:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False
        return _Closed()

    two_paths["env"].setattr(ib.socket, "create_connection", fake_connect)
    blocklist = ib.Blocklist(runner=_nft, manager_url="wss://edr.example/ws/agent", backend="nftables")
    result = blocklist.probe_manager()
    assert result["reachable"] is True and result["path"] == "lan" and result["endpoint"] == f"{LAN_IP}:443"
    assert [p["reachable"] for p in result["paths"]] == [False, True]
    # Agent đang ở đường nội bộ: hỏi đường đó trước, không tốn 4 giây chờ đường công khai
    calls.clear()
    on_lan = ib.Blocklist(runner=_nft, manager_url="wss://edr.example/ws/agent", websocket_peer=(LAN_IP, 443),
                          backend="nftables")
    assert on_lan.probe_manager()["reachable"] is True and calls == [(LAN_IP, 443)]


def test_management_probe_without_a_lan_url_is_unchanged(lab):
    lab["env"].setattr(ib.socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
    blocklist = ib.Blocklist(runner=_nft, manager_url="wss://edr.example/ws/agent", backend="nftables")
    assert blocklist.probe_manager() == {"reachable": False, "endpoint": "edr.example:443", "error": "OSError"}
    assert blocklist.manager_endpoint() == ("edr.example", 443)


@pytest.mark.parametrize("peer", [(LAN_IP, 443), (PUBLIC_IP, 443), None], ids=["đang ở LAN", "đang ở công khai", "chưa nối"])
def test_isolation_keeps_both_manager_paths_open(two_paths, peer):
    from commands import scoped_isolation as iso
    _port_, pairs = iso._isolation_addresses("wss://edr.example/ws/agent", peer)
    allowed = {(str(address), port) for address, port in pairs}
    assert {(LAN_IP, 443), (PUBLIC_IP, 443), ("203.0.113.201", 443)} <= allowed


def test_isolation_rules_allow_each_path_on_its_own_port(two_paths):
    from commands import scoped_isolation as iso
    two_paths["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}:8443/ws/agent")
    scripts = []
    two_paths["env"].setattr(iso, "run_json", lambda *a, **k: {"nftables": []})
    two_paths["env"].setattr(iso, "run", lambda *a, **k: scripts.append(k.get("input_data", b"").decode()) or "")
    two_paths["env"].setattr(iso, "take_containment_priority", lambda: None)
    two_paths["env"].setattr(iso.Path, "exists", lambda self: False)

    class _Lock:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False
    two_paths["env"].setattr(iso, "firewall_lock", lambda: _Lock())
    assert iso.scoped_isolation("isolate", "wss://edr.example/ws/agent", (LAN_IP, 8443))["status"] == "success"
    script = scripts[-1]
    assert f"output ip daddr {LAN_IP} tcp dport 8443 accept" in script
    assert f"output ip daddr {PUBLIC_IP} tcp dport 443 accept" in script
    assert f"input ip saddr {LAN_IP} tcp sport 8443 ct state established accept" in script


def test_isolation_fails_closed_when_no_manager_address_is_known(lab):
    from commands import scoped_isolation as iso
    lab["env"].setattr(manager_path.socket, "getaddrinfo", _resolver)
    with pytest.raises(CollectionError):
        iso._isolation_addresses("wss://khong-phan-giai.example/ws/agent", None)


@pytest.mark.parametrize("backend", ["nftables", "iptables"])
def test_syn_protect_exempts_the_addresses_of_both_paths(two_paths, tmp_path, backend):
    from commands import syn_protect as command
    from syn_protect import SynProtect
    addresses = command._manager_ips()
    assert addresses == [PUBLIC_IP, "203.0.113.201", LAN_IP]
    protect = SynProtect(state_path=str(tmp_path / "state.json"), dry_run=True, backend=backend)
    receipt = protect.enable("p" * 32, None, ["203.0.113.9"], manager_ips=addresses)
    planned = "\n".join(" ".join(map(str, step)) if isinstance(step, (list, tuple)) else str(step)
                        for step in receipt["planned"])
    for address in addresses:
        assert address in planned
    assert receipt["manager_ips"] == addresses


def test_syn_protect_without_a_lan_url_adds_no_manager_rule_for_a_hostname(lab, tmp_path):
    from commands import syn_protect as command
    from syn_protect import SynProtect
    lab["env"].setattr(manager_path.socket, "getaddrinfo", _resolver)
    assert command._manager_ips() == []          # không cấu hình URL nào → không thêm gì, như trước
    receipt = SynProtect(state_path=str(tmp_path / "s.json"), dry_run=True, backend="nftables").enable(
        "q" * 32, "edr.alwayready.id.vn", ["203.0.113.9"])
    assert receipt["manager_ip"] is None and receipt["manager_ips"] == []


def test_ufw_anchor_port_requires_the_lan_path_on_the_same_port(lab):
    import firewall_management as fm
    lab["env"].setenv("MANAGER_URL", "wss://edr.example/ws/agent")
    assert fm.manager_port() == 443
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}/ws/agent")
    assert fm.manager_port() == 443              # cùng cổng: quy tắc neo theo cổng che cả hai đường
    lab["env"].setenv("LAN_MANAGER_URL", f"wss://{LAN_IP}:8443/ws/agent")
    with pytest.raises(CollectionError, match="same TCP port"):
        fm.manager_port()


def test_both_service_units_read_the_same_environment_file():
    """Bộ tự hoàn tác tường lửa và Agent phải cùng thấy LAN_MANAGER_URL: cả hai nạp /etc/larp-agent/network.env."""
    for unit in ("larp-agent.service", "larp-firewall-rollback.service"):
        text = Path(agent_dir, unit).read_text()
        assert "EnvironmentFile=-/etc/larp-agent/network.env" in text
        assert "\nEnvironment=LAN_MANAGER_URL" not in text       # mặc định không bật
