"""Reuse của Threat Memory cho chuỗi web nhiều tiến trình.

Trước đây entry web_compromise_chain được lưu nhưng không bao giờ rebind trúng (usage_count=0):
incident mới sinh nhiều shell trùng tên -> role "process:bash" bị trùng -> rebind từ chối ->
chạy model lại. Role giờ gồm tên tiến trình CHA nên hai bash khác cha phân biệt được và
rebind khớp đúng-một; khi thực sự mơ hồ (cùng tên, cùng cha) thì vẫn từ chối -> chạy mới.

Test thuần logic (không DB, không model): dựng context tối giản, kiểm evidence_role +
make_template + rebind.
"""
from types import SimpleNamespace

import pytest

from app.services.ai import threat_memory as tm


class Ctx:
    """Context tối giản: evidence_role chỉ cần by_id (và verified_shell cho nhánh network)."""

    def __init__(self, procs):
        # procs: list (id, name, parent_id) — parent_id = "N/A" nghĩa là không có cha
        self.by_id = {pid: {"id": pid, "name": name, "parent": parent} for pid, name, parent in procs}
        self.verified_shell = None


def roles_of(ctx):
    return {pid: tm.evidence_role(item, ctx) for pid, item in ctx.by_id.items()}


def fp_from(ctx, *, platform="linux", rule_ids=("web_compromise_chain",)):
    return tm.Fingerprint(value="v", features={}, platform=platform,
                          rule_ids=list(rule_ids), roles=roles_of(ctx))


def verdict(ids, classification="likely_malicious"):
    return SimpleNamespace(evidence_ids=list(ids), classification=classification, confidence=0.85,
                           techniques=[{"id": "T1059.004", "evidence": ",".join(ids)}],
                           evidence_completeness="complete")


# python (web app) -> sh -> bash (reverse shell); một bash khác nằm dưới dash
WEBCHAIN = [("P1", "python", "N/A"), ("P2", "sh", "P1"), ("P3", "bash", "P2"),
            ("P5", "dash", "P2"), ("P4", "bash", "P5")]


def test_fingerprint_version_bumped_to_invalidate_old_roles():
    # Bump buộc entry role kiểu cũ (tf-1) tự hết hiệu lực, học lại; không cần migrate dữ liệu.
    assert tm.FINGERPRINT_VERSION == "tf-2"


def test_sibling_bash_disambiguated_by_parent():
    roles = roles_of(Ctx(WEBCHAIN))
    assert roles["P3"] == "process:bash<sh"
    assert roles["P4"] == "process:bash<dash"
    assert roles["P3"] != roles["P4"]  # hai bash không còn trùng role
    assert roles["P1"] == "process:python<∅"  # không cha -> '∅'


def test_webchain_template_rebinds_to_a_new_incident_with_different_ids():
    # Incident A: trích web-python và bash reverse-shell.
    template = tm.make_template(verdict(["P1", "P3"]), fp_from(Ctx(WEBCHAIN)))
    assert template["evidence_roles"] == ["process:python<∅", "process:bash<sh"]

    # Incident B: cùng cấu trúc nhưng P-id gán theo thứ tự khác (bash reverse-shell là P2, không
    # phải P3) -> role giữ nguyên -> rebind ra đúng id của B, chứng tỏ khớp theo VAI TRÒ chứ không
    # theo id. (Process id trong context thật luôn bắt đầu bằng 'P'.)
    ctx_b = Ctx([("P1", "python", "N/A"), ("P2", "bash", "P3"), ("P3", "sh", "P1"),
                 ("P4", "dash", "P3"), ("P5", "bash", "P4")])
    bound = tm.rebind(template, fp_from(ctx_b))
    assert bound["evidence_ids"] == ["P1", "P2"]       # python, bash-revshell của B
    assert bound["classification"] == "likely_malicious"
    assert bound["mitre_techniques"] == [{"id": "T1059.004", "evidence_ids": ["P1", "P2"]}]


def test_ambiguous_same_name_same_parent_refuses_no_guessing():
    # Hai bash CÙNG cha -> role trùng -> make_template từ chối (không đoán), triage chạy mới.
    ctx = Ctx([("P1", "sh", "N/A"), ("P2", "bash", "P1"), ("P3", "bash", "P1")])
    with pytest.raises(tm.Ineligible):
        tm.make_template(verdict(["P2"]), fp_from(ctx))


def test_rebind_refuses_when_role_missing_in_new_incident():
    # Kịch bản B thiếu vai trò mà template yêu cầu -> rebind từ chối -> chạy mới.
    template = tm.make_template(verdict(["P1", "P3"]), fp_from(Ctx(WEBCHAIN)))
    ctx_no_bash = Ctx([("P1", "python", "N/A"), ("P2", "sh", "P1")])  # không có bash<sh
    with pytest.raises(tm.Ineligible):
        tm.rebind(template, fp_from(ctx_no_bash))
