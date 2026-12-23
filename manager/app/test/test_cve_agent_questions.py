"""Question understanding of the CVE agent: the real questions that failed on 2026-12-23. All offline."""
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.agent import Agent
from app.models.base import Base
from app.models.cve_agent import CveCache
from app.models.vuln_intel import HostWeakness, SoftwareComponent, VulnFinding
from app.routers.v1.cve_agent_router import chat_event_stream
from app.services.cve_agent import agent as A

HOST = "metasploitable3-ub1404"
NOW = datetime.now(timezone.utc)


def cve(cve_id, description, score, published):
    return CveCache(cve_id=cve_id, description=description, cvss_score=score, cvss_severity="HIGH",
                    published_at=published, modified_at=NOW, fetched_at=NOW, content_hash=cve_id,
                    source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}")


@pytest.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite://")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as session:
        session.add_all([
            cve("CVE-2010-2075", "UnrealIRCd 3.2.8.1, as distributed on certain mirror sites, contains a Trojan Horse",
                7.5, datetime(2010, 6, 15, tzinfo=timezone.utc)),
            cve("CVE-2026-24224", "Improper validation of a quantity in a quantum library", 9.9, NOW),
            Agent(id=HOST, hostname=HOST, ip_address="10.0.0.4", mac_address="00:00:00:00:00:01"),
            SoftwareComponent(id="c1", agent_id=HOST, kind="unmanaged", product="unrealircd", version="3.2.8.1",
                              exe_path="/opt/unrealircd/Unreal3.2/src/ircd"),
            HostWeakness(dedup_key="w1", agent_id=HOST, kind="SUSPICIOUS_CODE", severity="CRITICAL",
                         status="VERIFIED_MODIFIED_BUILD", title="Binary đáng ngờ trong unrealircd 3.2.8.1"),
            VulnFinding(dedup_key="f1", agent_id=HOST, cve_id="CVE-2024-38474", package="apache2",
                        source_package="apache2", installed_version="2.4.7", classification="CONFIRMED_AFFECTED",
                        version_state="x", method="distro_tracker", cvss_score=9.8, severity="CRITICAL"),
        ])
        await session.commit()
        yield session
    await engine.dispose()


@pytest.mark.parametrize("question,expected", [
    ("hôm nay có lỗ hỏng cve nào mới liên quan ircd không", ["ircd"]),
    ("hom nay co lo hong cve nao moi lien quan ircd khong", ["ircd"]),
    ("Tìm lỗ hổng CISA KEV", []),
])
def test_vietnamese_words_are_not_keywords(question, expected):
    assert A._search_keywords(question) == expected


async def test_new_ircd_question_says_none_new_and_cites_only_ircd(db):
    ev = await A.gather_evidence(db, "hôm nay có lỗ hỏng cve nào mới liên quan ircd không")
    assert ev["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2010-2075"]
    assert "không có CVE nào công bố trong 7 ngày qua" in ev["note"]


async def test_recently_published_match_is_reported_as_new(db):
    db.add(cve("CVE-2026-5555", "InspIRCd crash", 7.0, NOW - timedelta(days=1)))
    await db.commit()
    ev = await A.gather_evidence(db, "cve mới liên quan ircd")
    assert ev["citations"] == ["https://nvd.nist.gov/vuln/detail/CVE-2026-5555"] and not ev["note"]


async def test_host_question_links_software_to_cve(db):
    ev = await A.gather_evidence(db, "metasploitable3 đang dính cve liên quan ircd nào")
    assert "CVE-2010-2075" in ev["answer"] and "unrealircd 3.2.8.1" in ev["answer"]
    assert "CVE-2024-38474" not in ev["answer"]


async def test_host_kev_question_does_not_claim_clean_without_catalog(db):
    ev = await A.gather_evidence(db, f"Tìm lỗ hổng CISA KEV trên {HOST}")
    assert "Chưa kết luận được" in ev["answer"] and ev["sufficient"] is False


async def test_host_most_severe_question(db):
    ev = await A.gather_evidence(db, f"Phân tích CVE nghiêm trọng nhất trên {HOST}")
    assert "CVE-2024-38474" in ev["answer"] and "CVSS 9.8" in ev["answer"]


async def test_host_data_never_reaches_the_model(db):
    async def forbidden(messages):
        raise AssertionError("host data must not be sent to a model")
        yield ""  # pragma: no cover

    question = f"Phân tích CVE nghiêm trọng nhất trên {HOST}"
    ev = await A.gather_evidence(db, question)
    text = "".join([e async for e in chat_event_stream(ev, [], streamer=forbidden)])
    assert "CVE-2024-38474" in text and text.count("event: done") == 1

    async def forbidden_complete(messages):
        raise AssertionError("host data must not be sent to a model")

    assert "CVE-2024-38474" in (await A.answer_question(db, question, now=0, completer=forbidden_complete))["answer"]
