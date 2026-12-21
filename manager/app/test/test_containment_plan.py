"""Ordered containment plan for a web compromise chain (inc_46ac3022428a, 14/12): backdoor.py (3819, root) with a bash
(3820) under it, attacker 192.168.0.128, no C2 socket observed yet, file hash not collected, Agent offline."""
import copy

from app.services.response.containment import covered_by, plan, stop_roots

FILE = "/tmp/uploads/backdoor.py"
CAPS = {"collect_process_evidence": True, "inspect_file": True, "quarantine_file": True, "terminate_process": True,
        "block_ip": True}


def proc(pid, parent, state, cmd, euid=0):
    return {"pid": pid, "parent_pid": parent, "process_start_time": 1000.0 + pid, "cmdline": cmd, "euid": euid,
            "exe": "/bin/x", "live": {"state": state}}


def lab(**over):
    view = {
        "agent_online": True, "capabilities": dict(CAPS), "actions": [], "network": [], "ip_blocks": [],
        "files": [{"path": FILE, "sha256": None, "state": "EXECUTION_OBSERVED"}],
        "processes": [
            proc(3817, 3768, "EXITED", f"/bin/sh -c ping -c 1 127.0.0.1;python3 {FILE}"),
            proc(3819, 3817, "RUNNING", f"python3 {FILE}"),
            proc(3820, 3819, "RUNNING", "/bin/bash"),
            proc(3821, 3820, "UNKNOWN", "/bin/bash"),
        ],
        "source_ips": ["192.168.0.128"],
        "requests": [{"id": "wlog_1", "method": "GET", "path": "/ping", "src_ip": "192.168.0.128"}],
    }
    view.update(over)
    return view


def by_id(steps):
    return {s["id"]: s for s in steps}


def action(kind, status, key, **target):
    return {"kind": kind, "status": status, "target": {"key": key, **target}}


def test_order_and_one_tree_stop_for_the_backdoor():
    steps = plan(lab())
    assert [s["id"] for s in steps] == ["preserve", "hash", "stop", "block", "quarantine", "verify", "remediate"]
    s = by_id(steps)
    assert s["preserve"]["action"]["kind"] == "collect_process_evidence"
    assert s["hash"]["action"] == {"kind": "inspect_file", "target": {"path": FILE}, "label": "Thu thập SHA-256",
                                   "approval": False}
    assert s["stop"]["action"]["target"]["pid"] == 3819          # the root, not 3820 separately
    assert "3820 dừng cùng" in s["stop"]["why"]
    assert s["block"]["action"] == {"type": "block_ip", "ip": "192.168.0.128", "label": "Đề xuất chặn 192.168.0.128",
                                    "approval": True}
    assert "chưa quan sát kết nối điều khiển ngược" in s["block"]["why"]
    assert s["quarantine"]["status"] == "blocked" and "SHA-256" in s["quarantine"]["reason"]
    assert s["verify"]["status"] == "blocked"
    assert any("/ping" in item for item in s["remediate"]["items"])
    assert any("root" in item for item in s["remediate"]["items"])


def test_roots_and_cover():
    procs = lab()["processes"]
    assert [p["pid"] for p in stop_roots(procs)] == [3819]
    assert covered_by(procs) == {3820: 3819}


def test_offline_agent_keeps_manager_side_and_approval_steps_available():
    s = by_id(plan(lab(agent_online=False)))
    assert s["preserve"]["status"] == "available"                 # built by the Manager from stored records
    assert s["hash"]["status"] == "blocked" and "offline" in s["hash"]["reason"]   # dispatches immediately
    assert s["stop"]["status"] == "available" and "offline" in s["stop"]["reason"]  # request waits for approval
    assert s["block"]["status"] == "available"


def test_progress_moves_each_step_forward():
    view = lab(
        actions=[action("collect_process_evidence", "VERIFIED", "bundle"),
                 action("terminate_process", "PENDING_APPROVAL", "process:3819:4819.0", pid=3819)],
        # a verified inspection found the file present with its on-disk SHA-256 — what quarantine needs (a bare
        # upload-time sha256 without an inspection is not enough; the Agent re-hashes on disk before moving it).
        files=[{"path": FILE, "sha256": "ab" * 32, "state": "EXECUTION_OBSERVED",
                "inspection": {"sha256": "ab" * 32, "exists": True}}],
        ip_blocks=[{"target_ip": "192.168.0.128", "status": "PENDING_APPROVAL", "effective_state": "NOT_BLOCKED"}],
    )
    s = by_id(plan(view))
    assert s["preserve"]["status"] == "done" and s["preserve"]["action"] is None
    assert s["hash"]["status"] == "done"
    assert s["stop"]["status"] == "in_progress" and s["stop"]["action"] is None
    assert s["block"]["status"] == "done"
    assert s["quarantine"]["status"] == "available" and "3819 vẫn đang chạy" in s["quarantine"]["why"]


def test_upload_hash_without_inspection_does_not_unlock_quarantine():
    """The chain records an upload-time SHA-256, but no live inspection ran yet. The Agent re-hashes on disk and
    refuses to move the file unless the hash matches, so quarantine must stay blocked and point the analyst at the
    inspect step instead of showing an 'available' button that the request would then 409 — the reported trap."""
    view = lab(files=[{"path": FILE, "sha256": "cd" * 32, "state": "EXECUTION_OBSERVED"}])  # upload sha, no inspection
    s = by_id(plan(view))
    assert s["hash"]["status"] == "available"                              # inspect is offered (agent online)...
    assert s["hash"]["action"]["kind"] == "inspect_file"
    assert s["quarantine"]["status"] == "blocked"                          # ...and quarantine waits on it
    assert s["quarantine"]["action"] is None and "SHA-256" in s["quarantine"]["reason"]


def test_c2_peer_is_preferred_over_the_request_source():
    s = by_id(plan(lab(network=[{"dst": "203.0.113.9:4444", "live": {"state": "ESTABLISHED"}}])))
    assert s["block"]["action"]["ip"] == "203.0.113.9" and "đã quan sát" in s["block"]["why"]
    verify = {c["label"]: c["ok"] for c in s["verify"]["items"]}
    assert verify["Không còn kết nối điều khiển đang mở"] is False


def test_everything_contained_verifies():
    view = lab(
        processes=[{**p, "live": {"state": "EXITED"}} for p in lab()["processes"]],
        files=[{"path": FILE, "sha256": "ab" * 32, "state": "QUARANTINED"}],
        ip_blocks=[{"target_ip": "192.168.0.128", "status": "VERIFIED", "effective_state": "BLOCKED"}],
        actions=[action("collect_process_evidence", "VERIFIED", "bundle")],
    )
    s = by_id(plan(view))
    assert {k: s[k]["status"] for k in ("preserve", "hash", "stop", "block", "quarantine", "verify")} == dict.fromkeys(
        ("preserve", "hash", "stop", "block", "quarantine", "verify"), "done")


def test_missing_capability_blocks_with_a_reason_and_no_button():
    caps = {**CAPS, "terminate_process": False, "block_ip": False}
    s = by_id(plan(lab(capabilities=caps)))
    assert s["stop"]["status"] == "blocked" and s["stop"]["action"] is None and "chưa báo hỗ trợ" in s["stop"]["reason"]
    assert s["block"]["status"] == "blocked" and s["block"]["action"] is None


def test_plan_does_not_mutate_its_input():
    view = lab()
    before = copy.deepcopy(view)
    plan(view)
    assert view == before
