"""PHẦN 1 — trợ lý CVE: phân loại ý, guard liên quan, câu hỏi về môi trường, fallback.

Chạy trên SQLite trong bộ nhớ; không gọi mô hình, không đụng cơ sở dữ liệu thật.
"""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import settings
from app.models.base import Base
from app.models.agent import Agent
from app.models.cve_agent import CveCache, KevCache
from app.models.incident import Incident
from app.models.vuln_intel import HostWeakness, VulnFinding
from app.routers.v1.cve_agent_router import chat_event_stream
from app.schemas.enums import AgentStatus, IncidentSeverity, IncidentStatus
from app.services.cve_agent import agent as A
from app.services.cve_agent import intent as I

HOST = "metasploitable3-ub1404"
OTHER = "web-01"
NOW = datetime.now(timezone.utc)


def cve(cve_id, description, score=7.5):
    return CveCache(cve_id=cve_id, description=description, cvss_score=score, cvss_severity="HIGH",
                    published_at=datetime(2020, 1, 1, tzinfo=timezone.utc), modified_at=NOW, fetched_at=NOW,
                    content_hash=cve_id, source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}")


def kev(cve_id, vendor, product):
    return KevCache(cve_id=cve_id, vendor=vendor, product=product, name=f"{vendor} {product} flaw",
                    required_action="Apply updates per vendor instructions.", date_added=NOW - timedelta(days=30),
                    source_url="https://www.cisa.gov/known-exploited-vulnerabilities-catalog", content_hash=cve_id,
                    fetched_at=NOW)


def finding(key, cve_id, package, version, classification, patch_status, exposure, agent=HOST, fixed=None):
    return VulnFinding(dedup_key=key, agent_id=agent, cve_id=cve_id, package=package, source_package=package,
                       installed_version=version, fixed_version=fixed, classification=classification,
                       version_state="x", method="distro_tracker", patch_status=patch_status, exposure=exposure)


def incident(iid, agent, severity, score, title, status=IncidentStatus.OPEN):
    return Incident(id=iid, agent_id=agent, title=title, severity=severity, status=status, risk_score=score,
                    created_at=NOW - timedelta(hours=2))


@pytest.fixture
async def db(monkeypatch):
    monkeypatch.setattr(settings, "AI_CVE_INTENT_ROUTER_ENABLED", True)
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        session.add_all([
            Agent(id=HOST, hostname=HOST, ip_address="10.0.0.4", mac_address="00:00:00:00:00:01",
                  status=AgentStatus.ACTIVE, last_seen=NOW),
            Agent(id=OTHER, hostname=OTHER, ip_address="10.0.0.5", mac_address="00:00:00:00:00:02",
                  status=AgentStatus.ACTIVE, last_seen=NOW - timedelta(days=2)),
            cve("CVE-2010-2075", "UnrealIRCd 3.2.8.1, as distributed on certain mirror sites, contains a Trojan Horse"),
            cve("CVE-2023-3545", "Improper sanitisation in the Chat room module of Pandora ITSM allows attackers to "
                                 "inject scripts into a chat window"),
            cve("CVE-2021-40438", "A crafted request uri-path can cause mod_proxy to forward the request"),
            kev("CVE-2021-40438", "Apache", "HTTP Server"),
            kev("CVE-2024-6387", "OpenBSD", "OpenSSH"),
            kev("CVE-2099-0001", "Quantum", "CatDV Server"),
            # In KEV + confirmed + listening, ESM-only fix
            finding("f1", "CVE-2021-40438", "apache2", "2.4.7", "CONFIRMED_AFFECTED", "FIX_ESM_ONLY", "LISTENING"),
            # In KEV but only a version match
            finding("f2", "CVE-2024-6387", "openssh-server", "6.6", "LIKELY_AFFECTED", "FIX_AVAILABLE",
                    "INSTALLED_ONLY", fixed="6.6p1-2ubuntu2.13"),
            # Confirmed, no fix, NOT in KEV -> must not outrank KEV items
            finding("f3", "CVE-2030-1111", "mysql-server", "5.5", "CONFIRMED_AFFECTED", "NO_FIX_YET", "LISTENING"),
            HostWeakness(dedup_key="w1", agent_id=HOST, kind="SUSPICIOUS_CODE", severity="CRITICAL",
                         status="VERIFIED_MODIFIED_BUILD", title="Binary đáng ngờ trong unrealircd 3.2.8.1"),
            incident("inc_web", HOST, IncidentSeverity.CRITICAL, 100.0,
                     f"Web Application Compromise: reverse shell to 10.9.9.9:4444 on Agent '{HOST}' (Score: 100)"),
            incident("inc_rev", HOST, IncidentSeverity.HIGH, 74.0, "[HIGH] High-Confidence Reverse Shell"),
            incident("inc_low", OTHER, IncidentSeverity.MEDIUM, 52.0, f"Authentication brute force on Agent '{OTHER}' (Score: 52.0)"),
            incident("inc_done", OTHER, IncidentSeverity.CRITICAL, 99.0, "Web Application Compromise",
                     status=IncidentStatus.RESOLVED),
        ])
        await session.commit()
        yield session
    await engine.dispose()


# --- bộ phân loại ý (thuần, không cần DB) ---------------------------------------------------------------------
@pytest.mark.parametrize("question,kind", [
    ("Máy nào đang nguy cơ cao nhất?", I.ENV_RISK_RANKING),
    ("may nao dang nguy co cao nhat", I.ENV_RISK_RANKING),
    ("Lỗ hổng nào cần vá gấp?", I.ENV_PATCH_PRIORITY),
    ("Phân tích CVE nghiêm trọng nhất", I.ENV_PATCH_PRIORITY),
    ("Có sự cố nghiêm trọng nào không?", I.ENV_INCIDENTS),
    ("Hệ thống tôi có an toàn không?", I.ENV_SAFETY),
    ("máy có dính virus không", I.ENV_SAFETY),
    ("mạng có bị gì lạ không", I.ENV_SAFETY),
    ("máy này có lỗ hổng gì", I.ENV_HOST_UNSPECIFIED),
    ("Sự cố này là gì?", I.INCIDENT_SCOPE),
    ("Giờ tôi nên làm gì?", I.INCIDENT_SCOPE),
    ("IP nào đang bị chặn?", I.INCIDENT_SCOPE),
    ("Lỗ này đã bị khai thác thật chưa?", I.CLARIFY_PRONOUN),
    ("nhắn tin trực tuyến thì sao", I.CLARIFY),
    ("thời tiết hôm nay thế nào", I.CLARIFY),
    ("", I.CLARIFY),
    ("CVE-2010-2075 là gì?", I.CVE_LOOKUP),
    ("Tạo luật phát hiện cho lỗ hổng này", I.RULE),
    ("Phát hiện kiểu tấn công vừa rồi.", I.RULE),
])
def test_classify_without_tokens(question, kind):
    assert I.classify(question, tech_tokens=A._tech_tokens(question)).kind == kind


def test_action_request_is_never_a_lookup():
    intent = I.classify("Chặn nó lại giúp tôi.", tech_tokens=[])
    assert intent.kind == I.INCIDENT_SCOPE and intent.action_request is True


def test_generic_words_alone_ask_back_instead_of_searching():
    intent = I.classify("chat room có an toàn không", tech_tokens=["chat", "room"])
    assert intent.kind == I.CLARIFY and intent.reason == "weak_terms"


def test_product_word_is_a_lookup():
    assert I.classify("UnrealIRCd có lỗ hổng gì không?", tech_tokens=["UnrealIRCd"]).kind == I.PRODUCT_LOOKUP


def test_named_host_wins_over_environment_wording():
    assert I.classify(f"Máy {HOST} có lỗ hổng gì?", has_host=True, tech_tokens=[]).kind == I.PRODUCT_LOOKUP


# --- guard liên quan ------------------------------------------------------------------------------------------
async def test_relevance_guard_keeps_products_and_drops_common_words(db):
    assert await A.product_like_tokens(db, ["UnrealIRCd"]) == ["UnrealIRCd"]
    assert await A.product_like_tokens(db, ["openssh"]) == ["openssh"]          # KEV product
    assert await A.product_like_tokens(db, ["apache2"]) == ["apache2"]          # digit shape / host package
    assert await A.product_like_tokens(db, ["chat", "room"]) == []              # generic words
    assert await A.product_like_tokens(db, ["xin"]) == []                       # not a product anywhere


async def test_chat_room_question_never_returns_an_unrelated_cve(db):
    ev = await A.gather_evidence(db, "chat room có an toàn không")
    assert ev["intent"] == I.CLARIFY and ev["citations"] == []
    assert "Chưa rõ ý câu hỏi" in ev["answer"] and "CVE-2023-3545" not in ev["answer"]
    assert "Pandora" not in ev["answer"] and len(ev["suggestions"]) >= 2


async def test_greeting_asks_back(db):
    ev = await A.gather_evidence(db, "xin chào")
    assert ev["intent"] == I.CLARIFY and "Chưa rõ ý câu hỏi" in ev["answer"]


async def test_router_off_keeps_the_previous_behaviour(db, monkeypatch):
    monkeypatch.setattr(settings, "AI_CVE_INTENT_ROUTER_ENABLED", False)
    ev = await A.gather_evidence(db, "chat room có an toàn không")
    assert "answer" not in ev and "CVE-2023-3545" in ev["grounding"]     # the old keyword search, untouched


# --- (b) câu hỏi về môi trường --------------------------------------------------------------------------------
async def test_risk_ranking_names_the_real_worst_host(db):
    ev = await A.gather_evidence(db, "Máy nào đang nguy cơ cao nhất?")
    text = ev["answer"]
    assert ev["intent"] == I.ENV_RISK_RANKING
    assert text.splitlines()[0] == f"Máy đang có nguy cơ cao nhất: {HOST}."
    assert "2 sự cố đang mở" in text and "100/100" in text and "inc_web" in text
    assert f"{OTHER}: 1 sự cố đang mở" in text and "đang mất kết nối" in text
    assert "inc_done" not in text                     # resolved incidents do not count
    assert "Chưa tìm thấy" not in text


async def test_patch_priority_orders_kev_then_confirmed_and_ignores_cvss(db):
    ev = await A.gather_evidence(db, "Lỗ hổng nào cần vá gấp?")
    text = ev["answer"]
    assert ev["intent"] == I.ENV_PATCH_PRIORITY
    assert text.index("apache2") < text.index("openssh-server")       # KEV+confirmed before KEV+version-only
    assert "mysql-server" not in text                                  # not in KEV: below the cut while KEV items exist
    assert "đã xác nhận máy bị ảnh hưởng" in text and "mới khớp theo phiên bản" in text
    assert "bật ESM hoặc nâng cấp hệ điều hành" in text and "6.6p1-2ubuntu2.13" in text
    assert "Không xếp theo điểm CVSS" in text and HOST in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-40438" in ev["citations"]


async def test_patch_priority_without_kev_falls_back_to_confirmed_running(db):
    for row in (await db.scalars(__import__("sqlalchemy").select(KevCache))).all():
        await db.delete(row)
    await db.commit()
    ev = await A.gather_evidence(db, "Lỗ hổng nào cần vá gấp?")
    assert "mysql-server" in ev["answer"] and "chưa có bản vá" in ev["answer"]
    assert "chưa tải được" in ev["answer"] and ev["sufficient"] is False     # KEV catalog missing is stated


async def test_patch_priority_with_no_scan_results_says_so(db):
    for row in (await db.scalars(__import__("sqlalchemy").select(VulnFinding))).all():
        await db.delete(row)
    await db.commit()
    ev = await A.gather_evidence(db, "Lỗ hổng nào cần vá gấp?")
    assert "Chưa có kết quả quét lỗ hổng" in ev["answer"] and ev["sufficient"] is False


async def test_incidents_overview_counts_open_incidents_only(db):
    ev = await A.gather_evidence(db, "Có sự cố nghiêm trọng nào không?")
    text = ev["answer"]
    assert text.startswith("Có. Hiện có 3 sự cố đang mở: 1 nghiêm trọng, 1 cao, 1 trung bình.")
    assert "Máy chủ web bị xâm nhập và bị mở kênh điều khiển từ xa" in text and "inc_done" not in text


async def test_safety_overview_does_not_claim_safe_with_open_high_incidents(db):
    ev = await A.gather_evidence(db, "Hệ thống tôi có an toàn không?")
    assert ev["answer"].startswith("Chưa thể coi là an toàn")
    assert "1/2 máy đang gửi dữ liệu về" in ev["answer"] and OTHER in ev["answer"]


async def test_virus_question_states_the_limit(db):
    ev = await A.gather_evidence(db, "máy có dính virus không")
    assert "không quét virus" in ev["answer"]


async def test_unnamed_host_lists_real_hosts(db):
    ev = await A.gather_evidence(db, "máy này có lỗ hổng gì")
    assert "Bạn muốn hỏi về máy nào?" in ev["answer"] and HOST in ev["answer"] and OTHER in ev["answer"]


async def test_action_request_points_to_the_right_place_and_changes_nothing(db):
    ev = await A.gather_evidence(db, "Chặn nó lại giúp tôi.")
    assert ev["intent"] == I.INCIDENT_SCOPE
    assert "không chặn" in ev["answer"] and "Trợ lý ứng phó" in ev["answer"] and "inc_web" in ev["answer"]


# --- (a) tra cứu công khai vẫn như cũ + KEV + fallback --------------------------------------------------------
async def test_product_lookup_still_cites(db):
    ev = await A.gather_evidence(db, "UnrealIRCd có lỗ hổng gì không?")
    assert ev["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"] and "answer" not in ev


async def test_cve_not_in_kev_is_stated_without_claiming_never_exploited(db):
    ev = await A.gather_evidence(db, "CVE-2010-2075 đã bị khai thác thật chưa?")
    assert "chưa có trong danh mục CISA KEV" in ev["note"] and "chưa thể kết luận" in ev["note"]
    assert '"in_cisa_kev": false' in ev["grounding"]


async def test_cve_in_kev_is_stated_from_the_catalog(db):
    ev = await A.gather_evidence(db, "CVE-2021-40438 đã bị khai thác thật chưa?")
    assert "ĐÃ bị khai thác ngoài thực tế" in ev["note"] and '"in_cisa_kev": true' in ev["grounding"]


async def test_kev_question_about_a_product_is_filtered_to_that_product(db):
    ev = await A.gather_evidence(db, "openssh có lỗ hổng nào đang bị khai thác")
    assert "CVE-2024-6387" in ev["grounding"] and "CatDV" not in ev["grounding"]


async def test_unknown_product_gets_a_helpful_fallback_not_a_dead_end(db):
    ev = await A.gather_evidence(db, "log4j có lỗ hổng gì")
    assert ev["rows"] == 0 and "log4j" in ev["fallback"] and "Bạn có thể hỏi" in ev["fallback"]
    text = "".join([e async for e in chat_event_stream(ev, [], streamer=None)])
    assert "event: suggestions" in text and text.count("event: done") == 1
    assert "Chưa tìm thấy CVE/KEV khớp trong dữ liệu đã tải" not in text      # the old dead-end line is gone


# --- dữ liệu nội bộ không rời máy -----------------------------------------------------------------------------
@pytest.mark.parametrize("question", [
    "Máy nào đang nguy cơ cao nhất?", "Lỗ hổng nào cần vá gấp?", "Có sự cố nghiêm trọng nào không?",
    "Hệ thống tôi có an toàn không?", "máy này có lỗ hổng gì", "Chặn nó lại giúp tôi.", "chat room có an toàn không",
    f"Máy {HOST} có lỗ hổng gì?",
])
async def test_environment_answers_never_call_the_model(db, question):
    async def forbidden(messages):
        raise AssertionError("internal data must not be sent to a model")
        yield ""  # pragma: no cover

    ev = await A.gather_evidence(db, question)
    text = "".join([e async for e in chat_event_stream(ev, [], streamer=forbidden)])
    assert text.count("event: done") == 1 and "event: token" in text

    async def forbidden_complete(messages):
        raise AssertionError("internal data must not be sent to a model")

    out = await A.answer_question(db, question, now=0, completer=forbidden_complete)
    assert out["answer"] and out["tool_calls"] == 0


def test_public_question_masks_host_names_and_ips():
    host = {"id": HOST, "hostname": HOST, "tokens": {"metasploitable3"}}
    masked = A.public_question(f"CVE-2010-2075 trên {HOST} (10.0.0.4) thế nào", host)
    assert HOST not in masked and "metasploitable3" not in masked and "10.0.0.4" not in masked
    assert "CVE-2010-2075" in masked


async def test_cve_plus_host_question_keeps_the_host_line_out_of_the_model_prompt(db):
    ev = await A.gather_evidence(db, f"CVE-2010-2075 trên {HOST} thế nào")
    assert HOST in ev["note"]                              # shown to the user
    assert HOST not in ev["public_question"] and HOST not in ev.get("public_note", "")
    assert HOST not in ev["grounding"]


# --- câu trả lời bị cụt không được coi là hoàn chỉnh ----------------------------------------------------------
async def test_gemini_reply_cut_by_token_limit_is_reported(monkeypatch):
    import httpx
    from app.services.cve_agent import model as CM
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    sse = (b'data: {"candidates":[{"content":{"parts":[{"text":"Mot nua cau"}]}}]}\n\n'
           b'data: {"candidates":[{"content":{"parts":[{"text":" tra loi"}]},"finishReason":"MAX_TOKENS"}]}\n\n')
    transport = httpx.MockTransport(lambda req: httpx.Response(200, content=sse))
    chunks = []
    with pytest.raises(CM.ModelTruncated):
        async for chunk in CM.stream([{"role": "user", "content": "hi"}], model="gemini-flash-lite-latest",
                                     transport=transport):
            chunks.append(chunk)
    assert "".join(chunks) == "Mot nua cau tra loi"


async def test_chat_stream_tells_the_user_when_the_reply_was_cut(db):
    from app.services.cve_agent import model as CM

    async def cut(messages):
        yield "UnrealIRCd 3.2.8.1 có"
        raise CM.ModelTruncated("reply cut off (finishReason=MAX_TOKENS)")

    ev = await A.gather_evidence(db, "UnrealIRCd có lỗ hổng gì không?")
    text = "".join([e async for e in chat_event_stream(ev, [], streamer=cut)])
    assert "bị ngắt giữa chừng" in text and "CVE-2010-2075" in text and text.count("event: done") == 1
