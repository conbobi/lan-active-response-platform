"""Giải thích risk score: phép tính làm lại từ số đã lưu, đối chiếu với điểm thật, liên kết rule có thật.

Các mẫu dữ liệu dưới đây lấy đúng hình dạng risk_snapshot thật của lab ngày 13/12 (brute force SSH thành công
85 điểm, và sự cố 55.25 điểm sinh ra chỉ từ phần dư EMA).
"""
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.agent import Agent
from app.models.auth_event import AuthEvent
from app.models.base import Base
from app.models.incident import Incident
from app.models.rule_candidate import RuleCandidate
from app.services.incident import score_explanation as se
from app.services.incident.score_explanation import build_score_explanation, explain_score
from test_jwt_auth_and_sessions import jwt_lab, _login, _bearer  # noqa: F401

pytestmark = pytest.mark.asyncio

THRESHOLDS = {"alert": 50.0, "incident_creation_threshold": 50.0, "critical_bypass_threshold": 85.0,
              "severity_high": 70.0, "severity_critical": 85.0}
NORMAL = {"level": "normal", "multiplier": 1.0, "effective_multiplier": 1.0, "source": "mặc định"}


def _row(rule_id, score, *, weight=1.0, debounced=None, evidence=(), reason="r"):
    return {"rule_id": rule_id, "matched": score > 0, "raw_score": score,
            "debounced_score": score if debounced is None else debounced, "weight": weight,
            "weighted_contribution": round((score if debounced is None else debounced) * weight, 2),
            "evidence_ids": list(evidence), "reason": reason}


def _incident(score, severity, evidence, incident_id="inc-1", agent_id="agent-1"):
    return SimpleNamespace(id=incident_id, agent_id=agent_id, risk_score=score,
                           severity=SimpleNamespace(value=severity), detection_evidence=evidence)


def _aggregate(final, raw, breakdown, *, previous=None, ema=False, bypass=False, criticality=None, adjusted=None):
    return {
        "rule_id": "risk_assessment", "rule_version": "risk:1",
        "factors": [{"rule": "criticality", "score": None, "reason": "{...}"}],
        "risk_snapshot": {
            "source": "risk_assessment_service", "raw_score": raw,
            "adjusted_score": raw if adjusted is None else adjusted,
            "criticality": {**NORMAL, **(criticality or {})}, "smoothed_score": final,
            "previous_smoothed": previous, "ema_applied": ema, "security_attack_bypass": bypass,
            "thresholds": THRESHOLDS, "rule_breakdown": breakdown,
        },
    }


BRUTE_IDS = [f"auth_{i:040x}" for i in range(1, 16)]
BRUTE_EVIDENCE = {
    "rule_id": "authentication_brute_force", "rule_version": "risk:2",
    "factors": [{"rule": "brute_force", "score": 85.0, "reason": "authentication_brute_force from 192.168.0.1"}],
    "behavior": {"evidence_type": "authentication", "classification": "authentication_brute_force",
                 "brute_force_criteria": "failures_then_success_same_source", "source_ip": "192.168.0.1",
                 "failed_attempts": 17, "successful_attempts": 1, "source_event_ids": BRUTE_IDS},
    "risk_snapshot": {
        "source": "risk_assessment_service", "raw_score": 85.0, "adjusted_score": 85.0, "smoothed_score": 85.0,
        "previous_smoothed": 4.15, "ema_applied": False, "security_attack_bypass": True, "criticality": NORMAL,
        "thresholds": THRESHOLDS, "rule_breakdown": [_row("cpu_spike", 0), _row("brute_force", 85.0, evidence=BRUTE_IDS)],
    },
}


# ------------------------------------------------------------------ phép tính thuần

def test_ema_residue_incident_is_explained_as_leftover_of_previous_score():
    """Sự cố 55.25 của lab: không luật nào khớp; 0.35 × 0 + 0.65 × 85 = 55.25."""
    result = explain_score(_incident(55.25, "MEDIUM", _aggregate(55.25, 0.0, [_row("cpu_spike", 0)],
                                                                 previous=85.0, ema=True)))
    assert result["path"] == "risk_aggregate"
    assert result["reconciled"] is True
    formulas = [s["formula"] for s in result["steps"]]
    assert "Không luật nào khớp trong chu kỳ này → 0" in formulas
    assert "0.35 × 0 + 0.65 × 85 = 55.25" in formulas
    assert result["contributions"] == []          # "criticality" không phải luật
    assert any("phần còn lại của điểm 85" in n for n in result["notes"])
    assert result["severity"] == "medium"


def test_successful_brute_force_shows_criteria_points_and_evidence():
    result = explain_score(_incident(85.0, "CRITICAL", BRUTE_EVIDENCE))
    assert result["path"] == "behavior_finding"
    assert result["reconciled"] is True
    [item] = result["contributions"]
    assert item["rule_id"] == "brute_force" and item["contribution"] == 85.0
    assert item["basis"]["points"] == 85
    assert "rồi đăng nhập thành công" in item["basis"]["condition"]
    assert item["basis"]["observed"] == "17 lần thất bại, 1 lần thành công, từ 192.168.0.1"
    assert item["evidence_ids"] == BRUTE_IDS
    assert "85 × trọng số 1 = 85" in [s["formula"] for s in result["steps"]]


@pytest.mark.parametrize("criteria,points", [("password_burst_same_account_source", 75), (None, 55)])
def test_failure_only_brute_force_names_its_own_threshold(criteria, points):
    behavior = {**BRUTE_EVIDENCE["behavior"], "brute_force_criteria": criteria, "successful_attempts": 0,
                "classification": "authentication_brute_force" if criteria else "repeated_auth_failures"}
    snapshot = {**BRUTE_EVIDENCE["risk_snapshot"], "raw_score": float(points), "smoothed_score": float(points),
                "rule_breakdown": [_row("brute_force", float(points), evidence=BRUTE_IDS)]}
    evidence = {**BRUTE_EVIDENCE, "behavior": behavior, "risk_snapshot": snapshot,
                "factors": [{"rule": "brute_force", "score": float(points), "reason": "x"}]}
    result = explain_score(_incident(float(points), "HIGH", evidence))
    assert result["reconciled"] is True
    assert result["contributions"][0]["basis"]["points"] == points
    assert "thành công" not in result["contributions"][0]["basis"]["condition"]


def test_aggregate_sums_rules_applies_criticality_and_ema():
    rows = [_row("suspicious_process", 30.0), _row("network_connection", 10.0), _row("cpu_spike", 0)]
    # Σ = 40 → ×1.25 (máy quan trọng cao) = 50 → EMA 0.35 × 50 + 0.65 × 20 = 30.5
    evidence = _aggregate(30.5, 40.0, rows, previous=20.0, ema=True,
                          criticality={"level": "high", "multiplier": 1.25, "effective_multiplier": 1.25}, adjusted=50.0)
    result = explain_score(_incident(30.5, "LOW", evidence))
    formulas = [s["formula"] for s in result["steps"]]
    assert formulas[0] == "30 (Tiến trình đáng ngờ) + 10 (Kết nối mạng đáng ngờ) = 40"
    assert "min(100, 40 × 1.25) = 50" in formulas
    assert "0.35 × 50 + 0.65 × 20 = 30.5" in formulas
    assert result["reconciled"] is True
    assert [c["rule_id"] for c in result["contributions"]] == ["suspicious_process", "network_connection"]


def test_security_attack_bypasses_ema():
    evidence = _aggregate(60.0, 60.0, [_row("suspicious_process", 60.0)], previous=5.0, bypass=True)
    result = explain_score(_incident(60.0, "MEDIUM", evidence))
    ema = next(s for s in result["steps"] if s["key"] == "ema")
    assert ema["label"] == "Bỏ qua làm mượt EMA" and ema["result"] == 60.0
    assert result["reconciled"] is True


def test_anomaly_only_score_is_capped():
    rows = [_row("cpu_spike", 25.0), _row("ml_behavioral_anomaly", 20.0)]
    result = explain_score(_incident(35.0, "LOW", _aggregate(35.0, 35.0, rows)))
    cap = next(s for s in result["steps"] if s["key"] == "cap")
    assert cap["result"] == 35.0
    assert result["reconciled"] is True


def test_low_criticality_never_discounts_a_real_attack():
    evidence = _aggregate(90.0, 90.0, [_row("credential_dumping", 90.0)], bypass=True,
                          criticality={"level": "low", "multiplier": 0.7, "effective_multiplier": 1.0})
    result = explain_score(_incident(90.0, "CRITICAL", evidence))
    crit = next(s for s in result["steps"] if s["key"] == "criticality")
    assert "Không hạ điểm" in crit["formula"]
    assert result["reconciled"] is True


def test_web_chain_sums_stage_weights_and_shows_severity_floor():
    chain = {"conditions": [
        {"id": "web_spawned_shell", "label": "Web process sinh shell", "status": "OBSERVED", "weight": 40, "contribution": 40,
         "evidence_ids": ["P1"], "detail": "apache2 → sh"},
        {"id": "privileged_execution", "label": "Thực thi quyền root", "status": "OBSERVED", "weight": 20, "contribution": 20,
         "evidence_ids": ["P2"], "detail": "euid 0"},
        {"id": "outbound_connection", "label": "Kết nối ra", "status": "MISSING", "weight": 30, "contribution": 0,
         "evidence_ids": [], "detail": "Không có"},
    ], "score_breakdown": {"sum_of_weights": 60, "cap": 100, "final": 70, "rule": "HIGH: thực thi"},
        "severity_reason": "Web process thực thi shell/interpreter bất thường"}
    evidence = {"rule_id": "web_compromise_chain", "rule_version": "chain:1", "chain": chain}
    result = explain_score(_incident(70.0, "HIGH", evidence))
    assert result["path"] == "web_chain"
    assert result["steps"][0]["formula"] == "40 (Web process sinh shell) + 20 (Thực thi quyền root) = 60"
    assert any(s["key"] == "floor" and s["result"] == 70.0 for s in result["steps"])
    assert result["reconciled"] is True
    assert [c["rule_id"] for c in result["contributions"]] == ["web_spawned_shell", "privileged_execution"]


def test_sigma_rule_uses_fixed_severity_score():
    rid = str(uuid.uuid4())
    result = explain_score(_incident(75.0, "HIGH", {"rule_id": rid, "rule_version": "v3"}))
    assert result["path"] == "sigma_rule"
    assert result["reconciled"] is True
    assert "severity high → 75" in result["steps"][0]["formula"]


def test_mismatch_is_reported_never_forced_to_fit():
    evidence = _aggregate(70.0, 40.0, [_row("suspicious_process", 40.0)])
    result = explain_score(_incident(70.0, "HIGH", evidence))
    assert result["reconciled"] is False
    assert any("lệch 30" in n for n in result["notes"])


def test_missing_breakdown_says_so():
    result = explain_score(_incident(55.0, "MEDIUM", {}))
    assert result["path"] == "unknown" and result["steps"] == [] and result["reconciled"] is False
    assert "không lưu phân rã điểm" in result["summary"]


def test_formula_constants_match_the_detection_engine():
    from app.services.detection import risk_assessment_service as ras
    from app.services.rule_engine import RuleEngine
    assert se.EMA_ALPHA == ras.EMA_ALPHA
    assert se.ANOMALY_CAP == ras.ANOMALY_CAP
    for severity, score in se.SIGMA_SEVERITY_SCORE.items():
        assert RuleEngine._severity_to_score(None, severity) == score


def test_qa_score_answer_contains_the_calculation():
    from app.services.ai.qa_handlers import QAContext
    ctx = QAContext(incident=_incident(55.25, "MEDIUM", _aggregate(55.25, 0.0, [], previous=85.0, ema=True)),
                    facts=[], rules=[], risk={}, recon={}, summary={}, missing=[], actions=None, alts=[], view=None)
    calc = ctx.calculation()
    assert calc.startswith("Phép tính: ")
    assert "0.35 × 0 + 0.65 × 85 = 55.25" in calc and calc.count("55.25/100") == 1
    mismatched = QAContext(incident=_incident(70.0, "HIGH", _aggregate(70.0, 40.0, [_row("suspicious_process", 40.0)])),
                           facts=[], rules=[], risk={}, recon={}, summary={}, missing=[], actions=None, alts=[], view=None)
    assert mismatched.calculation() == ""   # không khớp thì không trình bày như một phép tính đúng


# ------------------------------------------------------------------ liên kết rule thật, bằng chứng gốc

@pytest.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        session.add(Agent(id="agent-1", hostname="agent-1", ip_address="10.0.0.1", mac_address="00:00:00:00:00:01"))
        await session.commit()
        yield session
    await engine.dispose()


async def test_core_rule_links_even_before_detection_rules_are_seeded(db):
    rules = await se.resolve_rules(db, ["brute_force", "not_a_rule"])
    assert rules["brute_force"]["link"] == "/rules/detection?rule=brute_force"
    assert rules["brute_force"]["exists"] is True
    assert rules["not_a_rule"]["link"] is None and rules["not_a_rule"]["exists"] is False


async def test_ai_rule_links_to_its_detail_page_only_when_it_exists(db):
    rule = RuleCandidate(id=uuid.uuid4(), rule_yaml="title: x", rule_name="Reverse shell", status="active")
    db.add(rule)
    await db.commit()
    missing = str(uuid.uuid4())
    rules = await se.resolve_rules(db, [str(rule.id), missing])
    assert rules[str(rule.id)]["link"] == f"/ai-dashboard/rules/{rule.id}"
    assert rules[missing]["link"] is None


async def test_endpoint_payload_resolves_auth_evidence_to_readable_records(db):
    from datetime import datetime, timezone
    db.add(AuthEvent(id=BRUTE_IDS[0], agent_id="agent-1", service="ssh", source_ip="192.168.0.1", username="root",
                     status="success", count=1, timestamp=datetime(2026, 12, 13, 4, 37, 18, tzinfo=timezone.utc)))
    db.add(AuthEvent(id=BRUTE_IDS[1], agent_id="agent-2", service="ssh", source_ip="192.168.0.1", username="root",
                     status="failed", count=1, timestamp=datetime(2026, 12, 13, 4, 37, 0, tzinfo=timezone.utc)))
    db.add(Incident(id="inc-1", title="t", description="d", agent_id="agent-1", risk_score=85.0,
                    detection_evidence=BRUTE_EVIDENCE))
    await db.commit()
    incident = await db.get(Incident, "inc-1")

    result = await build_score_explanation(db, incident)

    [item] = result["contributions"]
    assert item["rule"]["link"] == "/rules/detection?rule=brute_force"
    first, second = item["evidence"][0], item["evidence"][1]
    assert first["text"] == "Đăng nhập ssh thành công: tài khoản root từ 192.168.0.1"
    assert second["text"] is None  # bản ghi của máy khác không được gắn vào sự cố này


async def test_score_explanation_endpoint_readable_by_analyst(jwt_lab):
    client, _factory = jwt_lab
    token = _login(client, "soc-analyst", "AnalystPass!123").json()["access_token"]
    response = client.get("/api/v1/incidents/inc_jwt/score-explanation", headers=_bearer(token))
    assert response.status_code == 200, response.text
    assert set(response.json()) >= {"steps", "contributions", "reconciled", "final_score"}
    missing = client.get("/api/v1/incidents/nope/score-explanation", headers=_bearer(token))
    assert missing.status_code == 404


# ------------------------------------------------------------------ không còn sự cố "ma" từ phần dư EMA

async def test_ema_residue_without_any_matched_rule_opens_no_incident(mock_db, mock_notification_service):
    from app.schemas.risk import RiskAssessmentDTO
    from app.services.detection.risk_assessment_service import RiskAssessmentService
    service = RiskAssessmentService(mock_db)
    service.risk_repo = MagicMock(add=AsyncMock(), get_latest_by_agent=MagicMock(
        return_value=[MagicMock(smoothed_score=85.0, score=85.0)]))
    service.agent_repo = MagicMock(get=AsyncMock(return_value=MagicMock(hostname="agent-1")))
    service.whitelist_service = MagicMock(is_whitelisted=AsyncMock(return_value=False))
    service.setting_service = MagicMock(get_risk_thresholds=AsyncMock(return_value={
        "alert": 50.0, "incident_creation_threshold": 50.0, "auto_isolate": 80.0}))
    service.notification_service = mock_notification_service
    with patch.object(RiskAssessmentService, "evaluate", new_callable=AsyncMock, return_value=(0.0, {"total_score": 0.0})), \
            patch("app.services.detection.risk_assessment_service.get_effective_criticality", new_callable=AsyncMock,
                  return_value=("normal", 1.0, "mặc định")), \
            patch("app.services.response.policy_engine_service.PolicyEngineService.evaluate_and_execute",
                  new_callable=AsyncMock), \
            patch("app.services.detection.risk_assessment_service.IncidentService") as incidents:
        incidents.return_value.create_from_risk = AsyncMock()
        dto = RiskAssessmentDTO(agent_id="agent-1", cpu_usage=1.0, process_list=[], network_connections=[])
        record = await service.process_risk("agent-1", dto)
    assert record.smoothed_score == 55.25          # điểm của máy vẫn giảm dần như cũ
    incidents.return_value.create_from_risk.assert_not_called()
