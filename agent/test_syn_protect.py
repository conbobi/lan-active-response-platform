"""Kiểm thử syn_protect ở CHẾ ĐỘ CHẠY KHÔ (dry-run): không đổi tường lửa/sysctl máy.

Ba trường hợp bắt buộc theo đặc tả:
(a) gỡ syn_protect KHÔNG đụng rule block_ip (table/chain riêng biệt);
(b) Agent khởi động lại giữa chừng → lần chạy sau vẫn dọn được chain và trả lại
    giá trị tcp_syncookies cũ (trạng thái đọc từ đĩa);
(c) bật hai lần liên tiếp KHÔNG tạo rule trùng (idempotent theo protect_id).
"""
import os

import pytest

from syn_protect import SynProtect, compute_adaptive_syn_limit, recover


def _sp(tmp_path, backend, prev="0", clock=None):
    return SynProtect(
        state_path=os.path.join(str(tmp_path), "syn_protect.json"),
        dry_run=True, backend=backend,
        syncookies_reader=lambda: prev,
        now=(clock or (lambda: 1000.0)),
    )


def _joined(planned):
    return "\n".join(planned)


# ── (c) idempotent ───────────────────────────────────────────────────────────
@pytest.mark.parametrize("backend", ["nftables", "iptables"])
def test_enable_twice_no_duplicate_rules(tmp_path, backend):
    first = _sp(tmp_path, backend)
    r1 = first.enable("p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)
    assert r1["status"] == "dry_run"
    assert any("add rule" in c or "-A" in c for c in first.planned), "lần đầu phải thêm rule"

    # Agent coi như gọi lại cùng protect_id (instance mới, đọc lại state từ đĩa).
    second = _sp(tmp_path, backend)
    r2 = second.enable("p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)
    assert r2["status"] == "already_applied"
    assert not any("add rule" in c or "add table" in c or "-A" in c or "-N" in c for c in second.planned), \
        "lần hai KHÔNG được thêm rule/table mới"


# ── (b) khôi phục sau khi Agent khởi động lại ─────────────────────────────────
@pytest.mark.parametrize("backend", ["nftables", "iptables"])
def test_restart_then_disable_restores_state(tmp_path, backend):
    before = _sp(tmp_path, backend, prev="0")
    before.enable("p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)
    assert "write %s = 1" % "/proc/sys/net/ipv4/tcp_syncookies" in _joined(before.planned)

    # "Khởi động lại" = instance hoàn toàn mới, không có state trong RAM, chỉ có file.
    after = SynProtect(state_path=before._state_path, dry_run=True, backend=backend)
    res = after.disable()
    assert res["restored_syncookies"] == "0"
    assert "write /proc/sys/net/ipv4/tcp_syncookies = 0" in _joined(after.planned), "phải trả lại tcp_syncookies cũ"
    if backend == "nftables":
        assert "delete table inet larp_synprotect" in _joined(after.planned)
    else:
        assert "-X LARP_SYNPROT_IN" in _joined(after.planned)
    # State đã xóa.
    assert SynProtect(state_path=before._state_path, dry_run=True, backend=backend).status() == {"active": False}


# ── (a) gỡ syn_protect không đụng block_ip ────────────────────────────────────
@pytest.mark.parametrize("backend", ["nftables", "iptables"])
def test_disable_does_not_touch_block_ip(tmp_path, backend):
    sp = _sp(tmp_path, backend)
    sp.enable("p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)
    disabler = SynProtect(state_path=sp._state_path, dry_run=True, backend=backend)
    disabler.disable()
    blob = _joined(disabler.planned)
    # Tuyệt đối không nhắc tới table/chain của block_ip.
    assert "larp_blocklist" not in blob
    assert "LARP_BLOCK_IN" not in blob and "LARP_BLOCK_OUT" not in blob
    # Chỉ đụng đúng tài nguyên của syn_protect.
    if backend == "nftables":
        assert "larp_synprotect" in blob
    else:
        assert "LARP_SYNPROT_IN" in blob


# ── chi tiết rule & manager đi trước ─────────────────────────────────────────
def test_nftables_rules_shape(tmp_path):
    sp = _sp(tmp_path, "nftables")
    sp.enable("inc_1", "10.0.0.1", ["1.2.3.4", "5.6.7.8"], syn_limit=25, burst=50, ttl_seconds=300)
    blob = _joined(sp.planned)
    assert "add table inet larp_synprotect" in blob
    assert "limit rate over 25/second burst 50 packets drop" in blob
    assert "saddr 1.2.3.4" in blob and "saddr 5.6.7.8" in blob
    assert "insert rule inet larp_synprotect input ip saddr 10.0.0.1 accept" in blob  # manager đi trước


def test_iptables_rules_shape(tmp_path):
    sp = _sp(tmp_path, "iptables")
    sp.enable("inc_2", "10.0.0.1", ["1.2.3.4"], syn_limit=30, ttl_seconds=300)
    blob = _joined(sp.planned)
    assert "-N LARP_SYNPROT_IN" in blob
    assert "--hashlimit-above 30/sec" in blob and "--hashlimit-mode srcip" in blob
    assert "-I LARP_SYNPROT_IN 1 -s 10.0.0.1" in blob and "-j RETURN" in blob  # manager RETURN ở đầu


# ── auto-removal / recover ───────────────────────────────────────────────────
def test_recover_removes_expired(tmp_path):
    state = os.path.join(str(tmp_path), "syn_protect.json")
    SynProtect(state_path=state, dry_run=True, backend="nftables",
               syncookies_reader=lambda: "0", now=lambda: 1000.0).enable(
        "p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)  # hết hạn lúc 1600
    # Khởi động lại SAU khi đã hết hạn.
    res = recover(state_path=state, dry_run=True, now=lambda: 2000.0)
    assert res["action"] == "removed_expired"
    assert res["restored_syncookies"] == "0"


def test_recover_keeps_unexpired(tmp_path):
    state = os.path.join(str(tmp_path), "syn_protect.json")
    SynProtect(state_path=state, dry_run=True, backend="nftables",
               syncookies_reader=lambda: "1", now=lambda: 1000.0).enable(
        "p1", "10.0.0.1", ["1.2.3.4"], ttl_seconds=600)
    res = recover(state_path=state, dry_run=True, now=lambda: 1100.0)  # chưa hết hạn
    assert res["action"] == "still_active"
    assert res["remaining_seconds"] == 500


def test_per_source_mode_nftables_no_sources(tmp_path):
    # Không truyền IP nguồn (SYN flood giả IP) → dùng meter giới hạn mỗi IP nguồn theo cổng.
    sp = _sp(tmp_path, "nftables")
    r = sp.enable("inc_3", "10.0.0.1", sources=None, port=80, syn_limit=20, burst=40, ttl_seconds=600)
    assert r["mode"] == "per_source" and r["port"] == 80
    blob = _joined(sp.planned)
    assert "tcp dport 80" in blob
    assert "meter larp_syn_meter { ip saddr limit rate over 20/second burst 40 packets }" in blob
    assert "insert rule inet larp_synprotect input ip saddr 10.0.0.1 accept" in blob


def test_per_source_mode_iptables_no_sources(tmp_path):
    sp = _sp(tmp_path, "iptables")
    r = sp.enable("inc_4", "10.0.0.1", sources=[], port=80, syn_limit=20, ttl_seconds=600)
    assert r["mode"] == "per_source"
    blob = _joined(sp.planned)
    assert "--dport 80" in blob and "--hashlimit-mode srcip" in blob
    assert "-s " not in blob.split("hashlimit")[0].split("-A LARP_SYNPROT_IN")[-1]  # rule giới hạn KHÔNG kèm -s


def test_compute_adaptive_syn_limit():
    assert compute_adaptive_syn_limit() == 20
    assert compute_adaptive_syn_limit(100) == 155
    assert compute_adaptive_syn_limit(100000, ceiling=200) == 200
    assert compute_adaptive_syn_limit(0, floor=10) == 10
