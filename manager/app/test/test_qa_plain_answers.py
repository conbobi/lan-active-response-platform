"""PHẦN 2 — hỏi–đáp sự cố (Agent C): trả lời đúng ý câu hỏi, tiếng Việt có dấu, chạy cục bộ.

Thuần: không cơ sở dữ liệu, không mô hình. Ngữ cảnh dựng theo đúng hình dạng dữ liệu của sự cố reverse shell thật
(UnrealIRCd) và một sự cố "điểm rủi ro tăng vọt" không có bằng chứng tiến trình/mạng.
"""
from types import SimpleNamespace

import pytest

from app.core.config import settings
from app.services.ai import plain_language as PL
from app.services.ai import risk_analyst as RA
from app.services.ai.qa_handlers import EvidenceView
from app.services.ai.question_intent import classify
from app.services.ai.reasoning import Certainty, Claim, MatchedRule

HOST = "metasploitable3-ub1404"
BOILERPLATE = "Detection Engine ghi nhận"


@pytest.fixture
def plain(monkeypatch):
    monkeypatch.setattr(settings, "AI_QA_PLAIN_ANSWERS_ENABLED", True)


def _facts(*statements):
    return [Claim(fact_id=f"F{i}", statement=s, certainty=Certainty.OBSERVED, evidence_ids=[])
            for i, s in enumerate(statements, 1)]


def reverse_shell():
    incident = SimpleNamespace(
        id="inc_rev", title="[HIGH] High-Confidence Reverse Shell", agent_id=HOST,
        detection_evidence={
            "process": {"pid": 2819, "parent_pid": 2818, "name": "sh", "exe_path": "/bin/dash"},
            "ancestry": [{"pid": 2818, "parent_pid": 2817, "name": "bash", "exe_path": "/bin/bash"},
                         {"pid": 2817, "parent_pid": 1695, "name": "sh", "exe_path": "/bin/dash"},
                         {"pid": 1695, "parent_pid": 1, "name": "ircd", "exe_path": "/opt/unrealircd/Unreal3.2/src/ircd"},
                         {"pid": 1, "parent_pid": 0, "name": "init", "exe_path": "/sbin/init"}]})
    view = EvidenceView(
        processes=[{"id": "P1", "pid": 2819, "name": "sh", "cmdline": "sh", "euid": None},
                   {"id": "P2", "pid": 2818, "name": "bash", "cmdline": "bash -c exec 88<>/dev/tcp/172.16.212.3/4444"},
                   {"id": "P3", "pid": 2817, "name": "sh", "cmdline": "sh -c AB;bash"},
                   {"id": "P4", "pid": 1695, "name": "ircd", "cmdline": "/opt/unrealircd/Unreal3.2/src/ircd"},
                   {"id": "P5", "pid": 1, "name": "init", "cmdline": "/sbin/init"}],
        flows=[{"id": "N1", "protocol": "TCP", "src_ip": "172.16.212.4", "dst_ip": "172.16.212.3", "dst_port": 4444,
                "observed_at": "2026-12-24T10:40:35+00:00",
                "holders": [{"process": "P2", "pid": 2818, "socket_fds": [88], "stdio_fds": []},
                            {"process": "P1", "pid": 2819, "socket_fds": [0, 1, 2, 88], "stdio_fds": [0, 1, 2]}]}],
        first="2026-12-24T02:16:24+00:00", last="2026-12-24T10:40:36+00:00")
    facts = _facts("Detection Engine ghi nhận risk score 74.0/100, mức high.",
                   "Bằng chứng trong cửa sổ sự cố: 0 HTTP, 0 xác thực, 5 tiến trình, 1 kết nối mạng.",
                   "Chưa có hành động ứng phó nào được thực hiện cho sự cố này: không có bản ghi chặn IP, cách ly "
                   "hay diệt tiến trình.",
                   "Tiến trình trong cửa sổ sự cố: 5 — PID 2819 sh; PID 2818 bash.",
                   "Kết nối mạng trong cửa sổ sự cố: 1 — TCP 172.16.212.4 → 172.16.212.3:4444.",
                   "Thời gian hoạt động: từ 02:16:24 đến 10:40:36 UTC ngày 24/12/2026.")
    return dict(incident=incident, view=view, facts=facts, actions=[], classes=["Reverse shell"],
                rules=[MatchedRule(rule_id="builtin_linux_network_shell", label="Rule tạo sự cố")],
                risk={"final_score": 74.0, "severity": "high", "breakdown_available": False})


def spike():
    incident = SimpleNamespace(id="inc_spike", agent_id=HOST, detection_evidence={},
                               title=f"High Risk Threat Spike on Agent '{HOST}' (Score: 60.88)")
    facts = _facts("Detection Engine ghi nhận risk score 60.88/100, mức medium.",
                   "Rule cpu_spike đóng góp +9 điểm: Critical CPU spike (100.0%).",
                   "Bằng chứng trong cửa sổ sự cố: 0 HTTP, 0 xác thực, 0 tiến trình, 0 kết nối mạng.",
                   "Chưa có hành động ứng phó nào được thực hiện cho sự cố này: không có bản ghi chặn IP, cách ly "
                   "hay diệt tiến trình.")
    return dict(incident=incident, view=EvidenceView(first="2026-12-24T06:47:36+00:00"), facts=facts, actions=[],
                classes=[], rules=[MatchedRule(rule_id="cpu_spike", contribution=9.0)],
                risk={"final_score": 60.88, "severity": "medium", "breakdown_available": True})


def ask(question, data):
    cls = classify(question, data["facts"], evidenced_classes=data["classes"],
                   available={"risk_score", "evidence", "actions", "time_range"})
    out = RA.deterministic_conclusion(
        data["risk"], data["rules"], {"detail": ""}, {"correlation": {"note": ""}}, incident=data["incident"],
        facts=data["facts"], actions=data["actions"], classification=cls, view=data["view"], classes=data["classes"])
    return cls, out


# --- ánh xạ ý câu hỏi → nút trả lời ---------------------------------------------------------------------------
@pytest.mark.parametrize("question,node", [
    ("Sự cố này là gì?", "plain.what"),
    ("hệ thống bị cái gì vậy?", "plain.what"),
    ("đang có chuyện gì vậy?", "plain.what"),
    ("su co nay la gi", "plain.what"),
    ("máy có dính virus không", "plain.what"),
    ("Nó nguy hiểm cỡ nào?", "plain.severity"),
    ("sự cố này nghiêm trọng không?", "plain.severity"),
    ("Hệ thống tôi có an toàn không?", "plain.severity"),
    ("Kẻ tấn công vào bằng đường nào?", "plain.entry"),
    ("hacker xam nhap bang cach nao", "plain.entry"),
    ("Giờ tôi nên làm gì?", "plain.next_steps"),
    ("tôi nên làm gì?", "plain.next_steps"),
    ("xử lý thế nào", "plain.next_steps"),
    ("Máy nào đang nguy cơ cao nhất?", "plain.scope"),
    ("Có sự cố nghiêm trọng nào không?", "plain.scope"),
    ("UnrealIRCd có lỗ hổng gì không?", "plain.scope"),
    ("Tạo luật phát hiện cho lỗ hổng này", "plain.scope"),
    ("chat room có an toàn không", "plain.clarify"),
    ("Chặn nó lại giúp tôi.", "action.request"),
])
def test_question_maps_to_the_right_answer(plain, question, node):
    cls, _ = ask(question, reverse_shell())
    assert cls.nodes == [node] and cls.tier1_complete


def test_flag_off_keeps_the_previous_classification():
    for question in ("Sự cố này là gì?", "Nó nguy hiểm cỡ nào?", "Giờ tôi nên làm gì?"):
        assert not any(n.startswith("plain.") for n in classify(question).nodes)


def test_existing_nodes_still_win_over_scope(plain):
    cls, out = ask("Phát hiện kiểu tấn công vừa rồi.", reverse_shell())
    assert cls.nodes == ["attack_class.confirm"] and "Reverse shell" in out["conclusion"]


# --- nội dung câu trả lời: đúng trọng tâm, từ bằng chứng -----------------------------------------------------
def test_what_explains_the_attack_without_the_score(plain):
    _, out = ask("Sự cố này là gì?", reverse_shell())
    text = out["conclusion"]
    assert text.startswith("Máy bị mở kênh điều khiển từ xa (reverse shell)") and HOST in text
    assert "172.16.212.3:4444" in text and "sh (PID 2819)" in text
    assert BOILERPLATE not in text and "74" not in text and "risk score" not in text.lower()
    assert out["fact_ids"]                                  # every sentence still cites stored facts


def test_severity_gives_level_score_and_why(plain):
    _, out = ask("Nó nguy hiểm cỡ nào?", reverse_shell())
    text = out["conclusion"]
    assert text.startswith("Mức Cao — điểm rủi ro 74/100. Vì:")
    assert "kênh điều khiển tới 172.16.212.3:4444 đã được thiết lập" in text
    assert "Chưa có hành động ứng phó nào được ghi nhận" in text


def test_entry_shows_the_process_chain_and_labels_the_inference(plain):
    _, out = ask("Kẻ tấn công vào bằng đường nào?", reverse_shell())
    text = out["conclusion"]
    assert "ircd (PID 1695) → sh (PID 2817) → bash (PID 2818) → sh (PID 2819)" in text
    assert "/opt/unrealircd/Unreal3.2/src/ircd" in text and "suy luận" in text and "init" not in text


def test_next_steps_are_ordered_and_become_recommendations(plain):
    data = reverse_shell()
    _, out = ask("Giờ tôi nên làm gì?", data)
    steps = out["sentences"][0]["steps"]
    assert steps[0].startswith("Chặn địa chỉ 172.16.212.3")
    assert "sh (PID 2817)" in steps[1] and "Thu bằng chứng" in steps[1]
    assert "cô lập máy" in steps[2] and "ircd" in steps[3]
    assert "chỉ chạy khi bạn bấm xác nhận" in out["conclusion"]


def test_next_steps_do_not_repeat_a_block_that_was_already_done(plain):
    data = reverse_shell()
    data["actions"] = [{"kind": "block_ip", "status": "applied"}]
    _, out = ask("tôi nên làm gì?", data)
    assert "đã có lệnh chặn" in out["sentences"][0]["steps"][0]


def test_incident_without_evidence_says_what_is_unknown(plain):
    data = spike()
    _, entry = ask("Kẻ tấn công vào bằng đường nào?", data)
    assert entry["conclusion"].startswith("Chưa xác định được đường vào")
    _, steps = ask("Giờ tôi nên làm gì?", data)
    assert "chưa có địa chỉ hay tiến trình cụ thể để chặn" in steps["conclusion"]
    _, what = ask("Sự cố này là gì?", data)
    assert what["conclusion"].startswith("Điểm rủi ro của máy tăng đột biến") and "CPU tăng vọt" in what["conclusion"]
    _, sev = ask("Nó nguy hiểm cỡ nào?", data)
    assert sev["conclusion"].startswith("Mức Trung bình — điểm rủi ro 60.88/100.")


def test_out_of_scope_and_vague_questions_are_redirected_not_answered_with_boilerplate(plain):
    data = reverse_shell()
    _, system = ask("Máy nào đang nguy cơ cao nhất?", data)
    assert system["conclusion"].startswith("Câu này hỏi về toàn hệ thống") and "Lỗ hổng & CVE" in system["conclusion"]
    _, vuln = ask("UnrealIRCd có lỗ hổng gì không?", data)
    assert "không tra cứu lỗ hổng" in vuln["conclusion"] and "ircd (PID 1695)" in vuln["conclusion"]
    _, rule = ask("Tạo luật phát hiện cho lỗ hổng này", data)
    assert "Soạn Rule AI" in rule["conclusion"] and "ircd → sh → bash → sh" in rule["conclusion"]
    _, vague = ask("chat room có an toàn không", data)
    assert vague["conclusion"].startswith("Chưa rõ câu hỏi") and "Sự cố này là gì?" in vague["conclusion"]
    _, block = ask("Chặn nó lại giúp tôi.", data)
    assert "không tự chặn" in block["conclusion"] and "172.16.212.3" in block["conclusion"]


@pytest.mark.parametrize("question", [
    "Sự cố này là gì?", "Nó nguy hiểm cỡ nào?", "Kẻ tấn công vào bằng đường nào?", "Giờ tôi nên làm gì?",
    "Chặn nó lại giúp tôi.", "Máy nào đang nguy cơ cao nhất?", "chat room có an toàn không",
])
@pytest.mark.parametrize("build", [reverse_shell, spike])
def test_every_plain_answer_has_diacritics_and_no_boilerplate(plain, question, build):
    _, out = ask(question, build())
    assert PL.vietnamese_text_problem(out["conclusion"]) is None
    assert BOILERPLATE not in out["conclusion"] and "AI đang" not in out["conclusion"]


# --- tiếng Việt có dấu cho câu trả lời của mô hình ------------------------------------------------------------
def test_language_check_rejects_accentless_and_lookalike_answers(plain):
    bad = RA.language_check({"conclusion": "Ke tan cong da thuc hien tai len file dang ngo va thuc thi lenh."})
    assert bad is not None and bad.passed is False and "CÓ DẤU" in bad.detail
    lookalike = RA.language_check({"conclusion": "Hệ thốnɡ ghi nhậп mứᴄ rủi ro high với risk sᴄore 74.0/100."})
    assert lookalike.passed is False
    assert RA.language_check({"conclusion": "Kẻ tấn công đã tải tệp lạ lên máy chủ."}).passed is True


def test_language_check_is_off_with_the_flag():
    assert RA.language_check({"conclusion": "Ke tan cong da thuc hien tai len file dang ngo."}) is None


def test_plain_system_prompt_is_vietnamese_and_forbids_the_score_opening(plain):
    prompt = RA.system_prompt()
    assert "CÓ DẤU" in prompt and "Không mở đầu bằng điểm rủi ro" in prompt and "fact_ids" in prompt


def test_default_system_prompt_is_unchanged():
    assert RA.system_prompt() == RA.SYSTEM


# --- Agent C chạy cục bộ --------------------------------------------------------------------------------------
def test_analyst_is_local_by_default_even_with_a_cloud_key(monkeypatch):
    monkeypatch.delenv("AI_ANALYST_FORCE_LOCAL", raising=False)
    monkeypatch.setattr(RA.gemini_client, "has_key", lambda: True)
    assert RA.analyst_force_local() is True
    assert RA._use_gemini_first("gemini-flash-lite-latest") is False
    assert RA.analyst_revisions_for("gemini-flash-lite-latest") == RA.analyst_max_revisions()


def test_cloud_needs_an_explicit_opt_out(monkeypatch):
    monkeypatch.setattr(RA.gemini_client, "has_key", lambda: True)
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "0")
    assert RA.analyst_force_local() is False and RA._use_gemini_first("gemini-flash-lite-latest") is True
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "anything-else")
    assert RA.analyst_force_local() is True


# ── Khi không nhánh nào nhận ra câu hỏi ────────────────────────────────────────────────────────────────────────────

def test_vague_followup_without_history_asks_back_instead_of_waiting_for_the_model(plain):
    # Câu đầu tiên "… thì sao" không trỏ tới gì: hỏi lại ngay (trước đây chờ mô hình cục bộ ~2 phút).
    assert classify("nhắn tin trực tuyến thì sao", has_history=False).nodes == ["plain.clarify"]
    assert classify("nhan tin truc tuyen thi sao", has_history=False).nodes == ["plain.clarify"]
    # Có lượt hỏi trước thì "thì sao" có nghĩa: để mô hình trả lời dựa trên ngữ cảnh.
    assert classify("nhắn tin trực tuyến thì sao", has_history=True).nodes == ["general"]


def test_fallback_summary_is_plain_and_has_no_score_boilerplate(plain):
    data = reverse_shell()
    out = RA.deterministic_conclusion(
        data["risk"], data["rules"], {"detail": ""}, {"correlation": {"note": "x"}, "counts": {}},
        incident=data["incident"], intents=["general"], facts=data["facts"], actions=data["actions"],
        fallback_reason="verification_failed", view=data["view"], classes=data["classes"])
    text = out["conclusion"]
    assert text.startswith("Tôi chưa trả lời chắc được câu này từ bằng chứng của sự cố, nên tóm tắt lại sự cố:")
    assert BOILERPLATE not in text and "risk score" not in text
    assert "kênh điều khiển từ xa" in text and "Bạn có thể hỏi:" in text
    assert PL.vietnamese_text_problem(text) is None


def test_run_is_recorded_under_the_local_model_while_the_analyst_is_on_host(monkeypatch):
    monkeypatch.delenv("AI_ANALYST_FORCE_LOCAL", raising=False)
    monkeypatch.delenv("AI_ANALYST_MODEL", raising=False)
    assert RA.analyst_run_model() == RA.analyst_local_model()      # không ghi tên mô hình đám mây không dùng tới
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "false")
    assert RA.analyst_run_model() == RA.analyst_primary_model()


def test_flow_from_the_evidence_view_counts_as_an_outbound_flow():
    # Luồng trong gói bằng chứng mang địa chỉ dưới khoá "tuple": trước đây bị báo sai là "chưa có flow mạng".
    from app.services.ai.decision_trace import summarize_evidence_bundle
    incident = SimpleNamespace(id="inc_rev", detection_evidence={}, risk_score=74.0, severity="high", agent_id=HOST)
    context = SimpleNamespace(
        processes=[{"id": "P1", "pid": 2819, "name": "sh", "cmdline": "sh"}],
        flows=[{"id": "N1", "tuple": "tcp 172.16.212.4:51234 -> 172.16.212.3:4444", "direction": "outbound"}],
        http_events=[], auth_events=[], artifacts=[], notes=[], metadata={})
    note = summarize_evidence_bundle(incident, context)["correlation"]["note"]
    assert "chưa có flow mạng" not in note
