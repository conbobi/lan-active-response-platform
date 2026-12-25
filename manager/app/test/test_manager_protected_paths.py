"""Phía Manager từ chối lệnh chặn địa chỉ của CẢ HAI đường tới Manager: địa chỉ nội bộ của máy chủ
(LARP_PROTECTED_CIDRS, do scripts/lan_tls.sh bat ghi) và các địa chỉ của tên miền công khai (LARP_PROTECTED_HOSTS).
Hai biến để trống thì manager_protected() chạy đúng như trước và không phân giải tên nào."""
from types import SimpleNamespace

import pytest

from app.services.response import access_control, protected_hosts

LAN_IP, PUBLIC_IPS = "192.168.0.1", ["203.0.113.200", "2001:db8::200"]


# ── phía Manager từ chối chặn địa chỉ của cả hai đường ─────────────────────────────────
@pytest.fixture
def no_dns(monkeypatch):
    calls = []

    def resolver(host, *args, **kwargs):
        calls.append(host)
        if host != "edr.example":
            raise OSError("name not known")
        return [(2, 1, 6, "", (PUBLIC_IPS[0], 0)), (10, 1, 6, "", (PUBLIC_IPS[1], 0, 0, 0))]
    monkeypatch.setattr(protected_hosts.socket, "getaddrinfo", resolver)
    monkeypatch.delenv("LARP_PROTECTED_CIDRS", raising=False)
    monkeypatch.delenv("LARP_PROTECTED_HOSTS", raising=False)
    protected_hosts.reset_for_tests()
    yield calls
    protected_hosts.reset_for_tests()


AGENT_ROW = SimpleNamespace(ip_address="172.16.212.4")


def test_without_the_new_settings_nothing_is_resolved_and_nothing_changes(no_dns):
    assert access_control.manager_protected(LAN_IP, AGENT_ROW) is None
    assert access_control.manager_protected(PUBLIC_IPS[0], AGENT_ROW) is None
    assert access_control.manager_protected("172.16.212.4", AGENT_ROW) == "Đây là địa chỉ của chính Agent"
    assert no_dns == []


def test_manager_refuses_to_block_the_lan_address_and_the_public_addresses(no_dns, monkeypatch):
    monkeypatch.setenv("LARP_PROTECTED_CIDRS", f"{LAN_IP}/32")           # do scripts/lan_tls.sh bat ghi vào .env
    monkeypatch.setenv("LARP_PROTECTED_HOSTS", "edr.example")
    assert "danh sách bảo vệ" in access_control.manager_protected(LAN_IP, AGENT_ROW)
    for address in PUBLIC_IPS:
        assert "đường công khai tới Manager" in access_control.manager_protected(address, AGENT_ROW)
    assert access_control.manager_protected("203.0.113.31", AGENT_ROW) is None     # địa chỉ thử chặn vẫn chặn được
    assert no_dns.count("edr.example") == 1                              # giữ tạm, không phân giải lại mỗi lần hỏi


def test_public_addresses_stay_protected_when_the_name_stops_resolving(no_dns, monkeypatch):
    monkeypatch.setenv("LARP_PROTECTED_HOSTS", "edr.example")
    assert access_control.manager_protected(PUBLIC_IPS[0], AGENT_ROW)
    monkeypatch.setattr(protected_hosts, "TTL", 0.0)                     # hết hạn giữ tạm …
    monkeypatch.setattr(protected_hosts.socket, "getaddrinfo",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("mất Internet")))
    for _ in range(3):                                                   # … và lần phân giải sau thất bại
        assert access_control.manager_protected(PUBLIC_IPS[0], AGENT_ROW)
    assert access_control.manager_protected("203.0.113.31", AGENT_ROW) is None


def test_a_name_that_never_resolves_blocks_nothing_and_does_not_hang(no_dns, monkeypatch):
    monkeypatch.setenv("LARP_PROTECTED_HOSTS", "khong-co.example")
    assert access_control.manager_protected(PUBLIC_IPS[0], AGENT_ROW) is None
