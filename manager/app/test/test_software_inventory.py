"""Software beyond dpkg on the Metasploitable3 lab host: services, unmanaged software (ProFTPD, UnrealIRCd), Java JARs.

Data: ``testdata/software_ub1404_real.json`` was captured live from metasploitable3-ub1404 by the Agent's read-only
``software_inventory.collect`` (services, executables, hashes, version headers, build options, module banners,
source/object/ELF facts, JAR pom.properties) plus the real answers of NVD (cpeName), OSV (Maven) and CISA KEV for
what it found. Verdicts below come from those records and those facts; nothing is hardcoded as a finding.

Simulated: only the HTTP transport (recorded answers replayed) and, for the Agent collector tests, a throwaway
directory tree that stands in for /opt (the real host's evidence is in the fixture).
"""
from __future__ import annotations

import asyncio
import copy
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import zipfile
from pathlib import Path

import httpx
import pytest
from sqlalchemy import func, select

from app.models.vuln_intel import HostWeakness, IntelRecord, SoftwareComponent, VulnFinding
from app.services.vuln_intel import ai_analyst, assessment, inventory, monitor, software
from app.services.vuln_intel.report import build_markdown
from test_decision_trace import OUT_OF_SCOPE_HEADER, trace_env  # noqa: F401
from test_http_response_assist import ADMIN, ANALYST, lab  # noqa: F401
from test_network_module import AGENT
from test_vuln_assessment import QUERIES, UB, client_factory, enable_schedule, env, online, start_assessment  # noqa: F401

SW = json.loads((Path(__file__).parent / "testdata" / "software_ub1404_real.json").read_text(encoding="utf-8"))
MAVEN = {n: ids for _, n, _, ids in SW["maven_queries"]}
MAVEN_VERSION = {n: v for _, n, v, _ in SW["maven_queries"]}
AGENT_DIR = Path(__file__).parents[3] / "agent"


def agent_module(name):
    spec = importlib.util.spec_from_file_location(name, AGENT_DIR / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def payload(software=True):
    data = copy.deepcopy(UB["inventory"])
    data["collected_at"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
    if software:
        data["software"] = copy.deepcopy(SW["software"])
    return data


class LabSources:
    """Replays the recorded answers: NVD by cpeName, OSV (Ubuntu + Maven), CISA KEV. Records every host contacted."""

    def __init__(self, offline=False):
        self.offline, self.hosts, self.cpe_queries = offline, [], []

    def __call__(self, request):
        self.hosts.append(request.url.host)
        if self.offline:
            raise httpx.ConnectError("no route", request=request)
        url = request.url
        if url.host == "www.cisa.gov":
            items = [{"cveID": e["cve_id"], "vendorProject": e["vendor"], "product": e["product"], "dateAdded": e["date_added"],
                      "vulnerabilityName": e["name"], "dueDate": e["due_date"], "knownRansomwareCampaignUse": e["known_ransomware"]}
                     for e in SW["kev"]]
            filler = [dict(items[0], cveID=f"CVE-2001-{1000 + i}") for i in range(120)]
            return httpx.Response(200, json={"catalogVersion": SW["kev_version"], "vulnerabilities": items + filler})
        if url.host == "services.nvd.nist.gov":
            if "cpeName" in url.params:
                self.cpe_queries.append(url.params["cpeName"])
                raw = SW["nvd_raw_by_cpe"].get(url.params["cpeName"], [])
                return httpx.Response(200, json={"totalResults": len(raw), "vulnerabilities": raw})
            return httpx.Response(200, json={"totalResults": 0, "vulnerabilities": []})
        if url.path == "/v1/querybatch":
            results = []
            for q in json.loads(request.content)["queries"]:
                eco, name, version = q["package"]["ecosystem"], q["package"]["name"], q["version"]
                ids = MAVEN.get(name, []) if eco == "Maven" and MAVEN_VERSION.get(name) == version else QUERIES.get((eco, name, version), [])
                records = SW["osv"] if eco == "Maven" else UB["osv"]
                results.append({"vulns": [{"id": i, "modified": records[i]["modified"]} for i in ids]})
            return httpx.Response(200, json={"results": results})
        if url.path.startswith("/v1/vulns/"):
            osv_id = url.path.rsplit("/", 1)[1]
            rec = SW["osv"].get(osv_id) or UB["osv"].get(osv_id)
            return httpx.Response(200, json=rec) if rec else httpx.Response(404, json={"code": 5})
        return httpx.Response(404)


async def assessed(factory, sources=None):
    await_store = await store(factory)
    await enable_schedule(factory)
    sources = sources or LabSources()
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(sources))
    return await_store, sources


async def store(factory, data=None):
    async with factory() as db:
        result = await inventory.store(db, AGENT, data or payload())
        await db.commit()
    return result


async def rows(factory, model, **where):
    async with factory() as db:
        stmt = select(model).where(*(getattr(model, k) == v for k, v in where.items()))
        return (await db.scalars(stmt)).all()


def by_cve(findings):
    return {(f.source_package, f.cve_id): f for f in findings}


# ── 1-2, 5, 7-9: inventory of what dpkg does not know ──────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_unmanaged_services_are_inventoried_with_identity_evidence_and_hashes(env):
    _, factory = env
    result = await store(factory)
    assert result["software"] == {"services": 14, "unmanaged": 4, "jars": 239}
    comps = await rows(factory, SoftwareComponent, agent_id=AGENT)
    unmanaged = {c.product: c for c in comps if c.kind == "unmanaged" and c.product}
    proftpd, ircd = unmanaged["proftpd"], unmanaged["unrealircd"]
    assert not proftpd.managed and proftpd.package is None and proftpd.exe_path == "/opt/proftpd/sbin/proftpd"
    assert proftpd.version == "1.3.5" and proftpd.identity_source == "version_header"
    assert {"path": "/opt/proftpd/include/proftpd/version.h", "line": 5} == {
        k: e[k] for e in proftpd.facts["evidence"] if e["kind"] == "version_header" for k in ("path", "line")}
    assert [p["port"] for p in proftpd.ports] == [21]
    assert ircd.version == "3.2.8.1" and ircd.exe_path == "/opt/unrealircd/Unreal3.2/src/ircd"
    assert ircd.sha256 == "960b26d5a8cb6f7049e0d569b222d7f87de0c4390b75fc75b84096e41e0d0d03"
    assert sorted(p["port"] for p in ircd.ports) == [6667, 6697, 8067]
    macros = {(m["path"], m["line"]) for m in ircd.facts["source_indicators"]["macros"]}
    assert ("/opt/unrealircd/Unreal3.2/include/struct.h", 1382) in macros
    assert ("/opt/unrealircd/Unreal3.2/include/struct.h", 520) in macros
    use = ircd.facts["source_indicators"]["uses"][0]
    assert (use["path"], use["line"], use["guard"]) == ("/opt/unrealircd/Unreal3.2/src/s_bsd.c", 1436, "#ifdef DEBUGMODE3")
    jars = [c for c in comps if c.kind == "jar"]
    assert len(jars) == 239 and sum(1 for j in jars if j.product) == 174
    jetty = [j for j in jars if j.product == "org.eclipse.jetty:jetty-server"]
    assert jetty and jetty[0].version == "8.1.7.v20120910" and jetty[0].identity_source == "pom.properties"
    assert all(j.parent_id for j in jars)  # each JAR is tied to the Java service that loads it
    managed = {c.exe_path: c for c in comps if c.kind == "service" and c.managed}
    assert managed["/usr/sbin/sshd"].package == "openssh-server" and managed["/usr/sbin/sshd"].version == "1:6.6p1-2ubuntu2.13"
    java = [c for c in comps if c.kind == "service" and "java" in (c.exe_path or "")][0]
    assert "wrapper.key=<redacted>" in java.facts["cmdline"]  # the captured secret never reached the Manager


def test_jar_coordinates_come_only_from_pom_properties(tmp_path):
    mod = agent_module("software_inventory")
    with_pom = tmp_path / "anything.jar"
    with zipfile.ZipFile(with_pom, "w") as zf:
        zf.writestr("META-INF/maven/org.eclipse.jetty/jetty-server/pom.properties",
                    "groupId=org.eclipse.jetty\nartifactId=jetty-server\nversion=8.1.7.v20120910\n")
        zf.writestr("META-INF/MANIFEST.MF", "Implementation-Version: 8.1.7.v20120910\nBundle-SymbolicName: org.eclipse.jetty.server\n")
    named = tmp_path / "jetty-server-8.1.7.v20120910.jar"  # a telling file name, no pom.properties
    with zipfile.ZipFile(named, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Implementation-Version: 8.1.7.v20120910\n")
    meta = mod.jar_metadata(str(with_pom))
    assert meta["maven"][0] == {"groupId": "org.eclipse.jetty", "artifactId": "jetty-server", "version": "8.1.7.v20120910",
                                "source": "META-INF/maven/org.eclipse.jetty/jetty-server/pom.properties"}
    assert len(meta["sha256"]) == 64
    assert mod.jar_metadata(str(named))["maven"] == []
    bomb = tmp_path / "big.jar"
    with zipfile.ZipFile(bomb, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/maven/a/b/pom.properties", "groupId=a\nartifactId=b\nversion=1\n" + "#" * (200 << 10))
    assert mod.jar_metadata(str(bomb))["maven"] == []  # oversized entry is not read


def test_agent_collector_reads_files_only_and_never_runs_or_connects(tmp_path, monkeypatch):
    """A throwaway tree shaped like the lab host's /opt (contents taken from the captured evidence)."""
    mod = agent_module("software_inventory")
    root = tmp_path / "opt" / "proftpd"
    (root / "include" / "proftpd").mkdir(parents=True)
    (root / "sbin").mkdir()
    (root / "etc").mkdir()
    (root / "include" / "proftpd" / "version.h").write_text('#define PROFTPD_VERSION_NUMBER\t\t0x0001030505\n'
                                                           '#define PROFTPD_VERSION_TEXT\t\t"1.3.5"\n')
    (root / "include" / "proftpd" / "config.h").write_text("#define PR_BUILD_OPTS \" '--prefix=/opt/proftpd' "
                                                          "'--with-modules=mod_copy'\"\n/* #undef PR_USE_DSO */\n")
    shutil.copy("/bin/true", root / "sbin" / "proftpd")
    with open(root / "sbin" / "proftpd", "ab") as fh:
        fh.write(b"\0mod_copy/0.4\0mod_core.c\0mod_xfer.c\0")
    (root / "etc" / "proftpd.conf").write_text("ServerName x\nPort 21\n")  # no LoadModule: grep finds nothing
    calls = []
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: calls.append(a) or (_ for _ in ()).throw(AssertionError("exec")))
    monkeypatch.setattr(os, "system", lambda *a: calls.append(a) or (_ for _ in ()).throw(AssertionError("system")))
    monkeypatch.setattr(socket.socket, "connect", lambda *a: calls.append(a) or (_ for _ in ()).throw(AssertionError("connect")))
    found = mod.detect_proftpd(str(root / "sbin" / "proftpd"))
    assert found["version"] == "1.3.5" and found["build"]["options"] == ["--prefix=/opt/proftpd", "--with-modules=mod_copy"]
    assert "mod_copy" in found["build"]["static_modules"] and found["build"]["dso"] is False
    assert found["build"]["config_directives"] == []
    syms = mod.elf_symbols("/bin/true")
    assert syms is not None and syms["undefined"]  # real ELF dynamic symbols without nm/objdump
    assert calls == []
    assert mod.redact(["java", "-Dwrapper.key=AUc7SrpkZcHjzk_C", "--password", "s3cret", "-Dx=1"]) == \
        "java -Dwrapper.key=<redacted> --password <redacted> -Dx=1"


# ── 3-4, 6, 10-11: CVE correlation with prerequisites and false-positive rejection ────────────────────────────
def _component(product):
    comps = SW["software"]["components"]
    raw = next(c for c in comps if c.get("product") == product)
    comp = software.SoftwareComponent(id="c" * 32, agent_id=AGENT, kind="unmanaged", product=product, version=raw["version"],
                                      identity_source="version_header", exe_path=raw["exe"], ports=[{"port": 21}],
                                      facts={"build": software._build(raw.get("build")) if raw.get("build") else None,
                                             "source_indicators": software._indicators(raw.get("source_indicators")),
                                             "file": software._file(raw.get("file")), "evidence": []})
    return comp


def nvd(cve):
    return SW["nvd"][cve]


def test_proftpd_mod_copy_prerequisite_is_verified_from_the_build_not_from_the_config_grep():
    comp = _component("proftpd")
    v = software.evaluate_unmanaged(comp, nvd("CVE-2015-3306"), ("NONE", []), True)
    assert v["verdict"] == "CONFIRMED_AFFECTED" and v["verification"] == "PRECONDITIONS_VERIFIED"
    assert v["preconditions"][0]["name"] == "mod_copy" and v["preconditions"][0]["state"] == "PRESENT"
    assert "không cần LoadModule" in v["preconditions"][0]["detail"]
    # Only the version and an empty config grep known (no build facts): never NOT_AFFECTED, never CONFIRMED.
    blind = _component("proftpd")
    blind.facts = {"build": None}
    v = software.evaluate_unmanaged(blind, nvd("CVE-2015-3306"), ("NONE", []), True)
    assert v["verdict"] == "POSSIBLY_AFFECTED" and v["verification"] == "NEEDS_VERIFICATION"
    # Shared-module build where mod_copy is not listed: still not enough to say "absent".
    dso = _component("proftpd")
    dso.facts = {"build": dict(dso.facts["build"], dso=True, static_modules=["mod_core"], options=["--prefix=/opt/proftpd"])}
    assert software.evaluate_unmanaged(dso, nvd("CVE-2015-3306"), ("NONE", []), True)["verdict"] == "POSSIBLY_AFFECTED"
    # Not listening: prerequisites present but not exposed, so not CONFIRMED.
    assert software.evaluate_unmanaged(comp, nvd("CVE-2015-3306"), ("NONE", []), False)["verdict"] == "POSSIBLY_AFFECTED"


def test_proftpd_affected_ranges_and_false_positives():
    comp = _component("proftpd")
    assert software.cpe_range_match("1.3.5", nvd("CVE-2015-3306")["cpes"], "proftpd", "proftpd")[0] is True
    assert software.cpe_range_match("1.3.5a", nvd("CVE-2015-3306")["cpes"], "proftpd", "proftpd")[0] is False
    later = software.SoftwareComponent(**{k: getattr(comp, k) for k in ("id", "agent_id", "kind", "product", "exe_path",
                                                                       "ports", "facts", "identity_source")}, version="1.3.6")
    assert software.evaluate_unmanaged(later, nvd("CVE-2015-3306"), ("NONE", []), True)["reason"] == "CPE_OUT_OF_RANGE"
    up_to = nvd("CVE-2019-12815")  # "mod_copy in ProFTPD up to 1.3.5b"
    assert software.evaluate_unmanaged(comp, up_to, ("NONE", []), True)["verdict"] == "CONFIRMED_AFFECTED"
    tls = software.evaluate_unmanaged(comp, nvd("CVE-2016-3125"), ("NONE", []), True)
    assert tls["verdict"] == "NOT_AFFECTED" and tls["preconditions"][0]["state"] == "ABSENT"  # mod_tls not compiled
    other_release = software.evaluate_unmanaged(comp, nvd("CVE-2020-9272"), ("NONE", []), True)  # text says 1.3.7
    assert other_release["verdict"] == "POSSIBLY_AFFECTED" and other_release["verification"] == "NEEDS_VERIFICATION"
    ircd = _component("unrealircd")
    rejected = software.evaluate_unmanaged(ircd, nvd("CVE-2026-114713"), ("NONE", []), True)
    assert rejected["verdict"] == "REJECTED" and rejected["reason"] == "ADVISORY_RANGE_EXCLUDES"  # NVD says "* < 6.2.7.1"


def test_unrealircd_build_evidence_levels_never_claim_execution():
    ircd = _component("unrealircd")
    si, mtime = ircd.facts["source_indicators"], ircd.facts["file"]["mtime"]
    level, reasons = software.indicator_level(si, mtime)
    assert level == "VERIFIED_MODIFIED_BUILD"
    assert any("s_bsd.c:1436" in r for r in reasons) and any("import system" in r for r in reasons)
    no_objects = dict(si, objects=[])
    assert software.indicator_level(no_objects, mtime)[0] == "POTENTIALLY_BACKDOORED_BUILD"
    guard_off = dict(si, uses=[dict(u, guard_defined=None) for u in si["uses"]])
    assert software.indicator_level(guard_off, mtime)[0] == "SUSPICIOUS_SOURCE"
    assert software.indicator_level(None, mtime)[0] == "NONE"
    v = software.evaluate_unmanaged(ircd, nvd("CVE-2010-2075"), (level, reasons), True)
    assert v["verdict"] == "CONFIRMED_AFFECTED" and v["verification"] == "MODIFIED_BUILD_VERIFIED"
    v = software.evaluate_unmanaged(ircd, nvd("CVE-2010-2075"), ("NONE", []), True)  # version only
    assert v["verdict"] == "POSSIBLY_AFFECTED" and v["verification"] == "NEEDS_VERIFICATION"
    assert "CONFIRMED_MALICIOUS_EXECUTION" not in {software.indicator_level(si, mtime)[0]}


@pytest.mark.asyncio
async def test_full_assessment_on_the_lab_host(env):
    _, factory = env
    _, sources = await assessed(factory)
    assert set(sources.hosts) <= {"services.nvd.nist.gov", "api.osv.dev", "www.cisa.gov"}  # never the host's services
    assert sorted(sources.cpe_queries) == sorted(SW["nvd_by_cpe"])
    findings = by_cve(await rows(factory, VulnFinding, agent_id=AGENT))
    copy_bug = findings[("proftpd", "CVE-2015-3306")]
    assert copy_bug.classification == "CONFIRMED_AFFECTED" and copy_bug.verification == "PRECONDITIONS_VERIFIED"
    assert copy_bug.kev and copy_bug.component_type == "unmanaged" and copy_bug.install_path == "/opt/proftpd"
    assert copy_bug.cvss_score == 10.0 and copy_bug.cwe == ["CWE-284"]  # NVD CVSS 3.1 as recorded
    assert findings[("proftpd", "CVE-2016-3125")].classification == "NOT_AFFECTED"
    backdoor = findings[("unrealircd", "CVE-2010-2075")]
    assert backdoor.classification == "CONFIRMED_AFFECTED" and backdoor.verification == "MODIFIED_BUILD_VERIFIED"
    assert ("unrealircd", "CVE-2026-114713") not in findings  # NVD over-match rejected
    struts = findings[("org.apache.struts:struts2-core", "CVE-2017-5638")]
    assert struts.classification == "LIKELY_AFFECTED" and struts.kev and struts.component_type == "maven"
    jetty = {k: f for k, f in findings.items() if k[0].startswith("org.eclipse.jetty:")}
    assert {k[0] for k in jetty} <= {"org.eclipse.jetty:jetty-http", "org.eclipse.jetty:jetty-server",
                                     "org.eclipse.jetty:jetty-webapp", "org.eclipse.jetty:jetty-xml"}
    assert not any(k[0] == "org.eclipse.jetty:jetty-io" for k in findings)  # per artifact, not "all Jetty 8.1.7"
    assert all(f.classification != "CONFIRMED_AFFECTED" for f in jetty.values())  # version match only
    dpkg = [f for f in findings.values() if f.component_type is None]
    assert dpkg and all(f.agent_id == AGENT for f in findings.values())
    weaknesses = {w.kind: w for w in await rows(factory, HostWeakness, agent_id=AGENT)}
    assert {"UNSUPPORTED_OS", "LEGACY_PROTOCOL", "EXPOSED_SERVICE", "EXCESSIVE_PRIVILEGE", "SUSPICIOUS_CODE"} <= set(weaknesses)
    sus = weaknesses["SUSPICIOUS_CODE"]
    assert sus.status == "VERIFIED_MODIFIED_BUILD" and "Không có bằng chứng hành vi" in sus.detail
    assert any("CVE-2010-2075" in (r.get("id") or "") for r in sus.references)
    st = await status_of(factory)
    cov = st["software"]["coverage"]
    assert cov["services"] == 14 and cov["unmanaged"] == 4 and cov["unmanaged_identified"] == 2
    assert cov["jars"] == 239 and cov["jars_with_coordinates"] == 174
    assert cov["assessed"] == 2 + 174 and len(cov["unassessed"]) == 2 + 65


async def status_of(factory):
    async with factory() as db:
        return await assessment.agent_status(db, AGENT, is_admin=True)


@pytest.mark.asyncio
async def test_one_advisory_shared_by_several_jars_is_stored_once(env, monkeypatch):
    """Lab run 14/12: OSV:GHSA-j288-q9x7-2f5v came back for two JARs in one lookup; the second insert of the
    same record_id broke the whole assessment with a primary-key violation (ASSESSMENT_ERROR)."""
    _, factory = env
    monkeypatch.setitem(factory.kw, "autoflush", False)  # as app.core.database.AsyncSessionLocal
    shared = MAVEN["org.apache.struts:struts2-core"][0]
    for name in ("org.eclipse.jetty:jetty-http", "org.eclipse.jetty:jetty-server"):
        monkeypatch.setitem(MAVEN, name, [*MAVEN.get(name, []), shared])
    await assessed(factory)
    assert len(await rows(factory, IntelRecord, record_id=f"OSV:{shared}")) == 1
    findings = await rows(factory, VulnFinding, agent_id=AGENT)
    assert any(f.source_package == "org.eclipse.jetty:jetty-server" for f in findings)


@pytest.mark.asyncio
async def test_reassessment_creates_no_duplicates_and_keeps_dpkg_findings(env):
    _, factory = env
    await assessed(factory)
    async with factory() as db:
        before = await db.scalar(select(func.count()).select_from(VulnFinding))
        dpkg_before = await db.scalar(select(func.count()).select_from(VulnFinding).where(VulnFinding.component_type.is_(None)))
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(LabSources()))
    run_id, assessment_id = await start_assessment(factory)
    from app.services.vuln_intel.orchestrator import run_assessment
    online()
    await run_assessment(run_id, assessment_id, AGENT, "admin", session_factory=factory, include_ai=False,
                         client_factory=client_factory(LabSources()))
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(VulnFinding)) == before
        assert await db.scalar(select(func.count()).select_from(VulnFinding).where(
            VulnFinding.component_type.is_(None), VulnFinding.resolved_at.is_(None))) == dpkg_before
        dup = await db.execute(select(VulnFinding.dedup_key, func.count()).group_by(VulnFinding.dedup_key)
                               .having(func.count() > 1))
        assert dup.all() == []
        from app.services.ai.decision_trace import load_run_trace
        trace = await load_run_trace(db, run_id)
    stages = [e["stage"] for e in trace["events"] if e["event_type"] == "stage_completed"]
    for stage in ("SERVICE_EXECUTABLE_MAPPING", "PACKAGE_OWNERSHIP", "UNMANAGED_SOFTWARE_IDENTIFICATION",
                  "PRODUCT_VERSION_VERIFICATION", "SOFTWARE_CVE_LOOKUP", "AFFECTED_CONDITION_CHECK", "FALSE_POSITIVE_CHECK",
                  "CONFIGURATION_WEAKNESS_CHECK", "FINDING_VERIFICATION", "REPORT_GENERATION"):
        assert stages.count(stage) == 1, stage
    ownership = next(e for e in trace["events"] if e["stage"] == "PACKAGE_OWNERSHIP" and e["event_type"] == "stage_completed")
    assert ownership["evidence_refs"] and ownership["duration_ms"] is not None
    fp = next(e for e in trace["events"] if e["stage"] == "FALSE_POSITIVE_CHECK" and e["event_type"] == "stage_completed")
    assert "ADVISORY_RANGE_EXCLUDES" in fp["summary"] and "PRECONDITION_NOT_MET" in fp["summary"]


@pytest.mark.asyncio
async def test_offline_lookup_leaves_software_unassessed_and_says_0_cve_is_not_safe(env):
    _, factory = env
    data = payload()
    data["packages"] = [p for p in data["packages"] if p["name"] == "adduser"]  # dpkg part: no CVE
    await store(factory, data)
    await enable_schedule(factory)
    await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(LabSources(offline=True)))
    st = await status_of(factory)
    assert st["findings"]["affected"] == 0
    assert "0 CVE không có nghĩa là máy an toàn" in st["explanation"]
    assert st["software"]["coverage"]["assessed"] == 0


@pytest.mark.asyncio
async def test_scope_report_and_coverage_endpoint(env):
    client, factory = env
    await assessed(factory)
    r = await asyncio.to_thread(client.get, f"/api/v1/vuln-intel/agents/{AGENT}/software", headers=ANALYST)
    assert r.status_code == 200, r.text
    body = r.json()
    ftp = next(row for row in body["rows"] if row["kind"] == "service" and any(p["port"] == 21 for p in row["ports"]))
    assert ftp["product"] == "proftpd" and ftp["version"] == "1.3.5" and ftp["package"] is None
    assert ftp["status"] == "ASSESSED" and ftp["findings"]["CONFIRMED_AFFECTED"] >= 2 and len(ftp["evidence_ids"]) == 2
    ssh = next(row for row in body["rows"] if row["kind"] == "service" and any(p["port"] == 22 for p in row["ports"]))
    assert ssh["package"] == "openssh-server" and ssh["status"] == "ASSESSED_VIA_PACKAGE" and ssh["findings"]
    comp = await asyncio.to_thread(client.get, f"/api/v1/vuln-intel/components/{ftp['evidence_ids'][1]}", headers=ANALYST)
    assert comp.status_code == 200 and comp.json()["facts"]["build"]["options"][1] == "--with-modules=mod_copy"
    denied = await asyncio.to_thread(client.get, f"/api/v1/vuln-intel/components/{ftp['evidence_ids'][1]}",
                                     headers=OUT_OF_SCOPE_HEADER)
    assert denied.status_code in (401, 403)
    async with factory() as db:
        text = await build_markdown(db, AGENT)
    for heading in ("## Tóm tắt điều hành", "## Thông tin Agent", "## Kiểm kê dịch vụ", "## Phần mềm ngoài trình quản lý gói",
                    "## Danh sách CVE liên quan", "## Dấu hiệu mã nguồn/binary đáng ngờ", "## Điểm yếu cấu hình",
                    "## Giới hạn và phần chưa đánh giá", "## Tham chiếu advisory", "## Dấu hiệu khai thác thực tế trên máy"):
        assert heading in text, heading
    assert "960b26d5a8cb6f7049e0d569b222d7f87de0c4390b75fc75b84096e41e0d0d03" in text
    assert "s\\_bsd.c:1436" in text or "s_bsd.c:1436" in text
    assert "PRECONDITIONS\\_VERIFIED" in text and "MODIFIED\\_BUILD\\_VERIFIED" in text
    assert "<https://nvd.nist.gov/vuln/detail/CVE-2015-3306>" in text
    assert "MITRE ATT&CK (chỉ từ incident có bằng chứng hành vi)" in text  # never from a CVE alone


@pytest.mark.asyncio
async def test_ai_sees_software_evidence_and_cannot_raise_certainty(env, monkeypatch):
    _, factory = env
    await assessed(factory)
    prompts = []

    async def generate(url, model, system, user, schema, **kwargs):
        prompts.append(user)
        return {"fact_ids": ["F1"], "summary": "CVE-2015-3306 trên ProFTPD đã xác nhận điều kiện mod_copy.", "impact": "Cao.",
                "recommendations": ["Thay ProFTPD bằng bản đã vá."], "verification_steps": ["Đọc config.h (chỉ đọc)."],
                "limitations": ["Không thử khai thác."]}
    monkeypatch.setattr(ai_analyst, "generate_json", generate)
    async with factory() as db:
        from app.services.ai.decision_trace import trace_broker
        run = await trace_broker.create_task_run(db, task_type="vulnerability_analysis", requested_by="t", agent_id=AGENT)
        await db.commit()
    result = await ai_analyst.analyze(run.id, AGENT, None, session_factory=factory)
    assert result["conclusion_source"] == "AI_INFERENCE", [c for c in result["validation_results"] if not c["passed"]]
    assert "/opt/unrealircd/Unreal3.2/src/ircd" in prompts[0] and "VERIFIED_MODIFIED_BUILD" in prompts[0]
    assert "The ONLY vulnerability IDs you may write" in prompts[0]
    facts, allowed = None, None
    async with factory() as db:
        findings = (await db.scalars(select(VulnFinding).where(VulnFinding.agent_id == AGENT))).all()
    facts, allowed = ai_analyst.build_facts(findings, None, None, [], [], None)
    upgrade = {"fact_ids": ["F1"], "summary": "CVE-2016-7144 đã xác nhận bị ảnh hưởng trên UnrealIRCd.", "impact": "x",
               "recommendations": [], "verification_steps": [], "limitations": []}
    checks = {c.check_id: c.passed for c in ai_analyst.verify(upgrade, facts, allowed)}
    assert checks["no_certainty_upgrade"] is False  # CVE-2016-7144 is only POSSIBLY_AFFECTED
    backdoor = dict(upgrade, summary="Backdoor trong UnrealIRCd đã được kích hoạt.")
    assert {c.check_id: c.passed for c in ai_analyst.verify(backdoor, facts, allowed)}["no_exploitation_claim"] is False
    honest = dict(upgrade, summary="Backdoor trong UnrealIRCd chưa được kích hoạt theo dữ liệu hiện có; CVE-2015-3306 đã xác nhận điều kiện.")
    checks = {c.check_id: c.passed for c in ai_analyst.verify(honest, facts, allowed)}
    assert checks["no_exploitation_claim"] and checks["no_certainty_upgrade"]


@pytest.mark.asyncio
@pytest.mark.skipif(not os.getenv("LARP_PG_TEST_URL"), reason="set LARP_PG_TEST_URL to a throwaway PostgreSQL database")
async def test_postgresql_software_assessment_with_schema_upgrade():
    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.initializers.init_db import ensure_vuln_intel_schema
    from app.models.agent import Agent
    from app.models.base import Base
    engine = create_async_engine(os.environ["LARP_PG_TEST_URL"])
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        # vuln_findings as the previous release created it (no software columns): upgraded in place.
        await conn.execute(text("CREATE TABLE vuln_findings (id VARCHAR(32) PRIMARY KEY, dedup_key VARCHAR(64) NOT NULL, "
                                "agent_id VARCHAR(64) NOT NULL, cve_id VARCHAR(32) NOT NULL, package VARCHAR(128) NOT NULL, "
                                "source_package VARCHAR(128) NOT NULL, installed_version VARCHAR(128) NOT NULL, "
                                "fixed_version VARCHAR(128), classification VARCHAR(24) NOT NULL, patch_status VARCHAR(24) NOT NULL, "
                                "version_state VARCHAR(160) NOT NULL, method VARCHAR(48) NOT NULL, severity VARCHAR(16), "
                                "cvss_score FLOAT, cvss_vector VARCHAR(160), distro_urgency VARCHAR(32), kev BOOLEAN NOT NULL, "
                                "kev_date_added VARCHAR(16), exposure VARCHAR(16) NOT NULL, priority FLOAT NOT NULL, summary TEXT, "
                                "evidence JSONB NOT NULL, sources JSONB NOT NULL, cve_published_at TIMESTAMPTZ, "
                                "cve_modified_at TIMESTAMPTZ, intel_fetched_at TIMESTAMPTZ, first_seen_at TIMESTAMPTZ NOT NULL, "
                                "last_seen_at TIMESTAMPTZ NOT NULL, resolved_at TIMESTAMPTZ, notified_at TIMESTAMPTZ, "
                                "CONSTRAINT uq_vuln_finding_dedup UNIQUE (dedup_key))"))
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(ensure_vuln_intel_schema)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    assessment._locks.clear()
    monitor._sync_lock = None
    try:
        async with factory() as db:
            db.add(Agent(id=AGENT, hostname=AGENT, ip_address="192.0.2.1", mac_address="00:00:00:00:00:01"))
            await db.commit()
        await store(factory)
        await enable_schedule(factory)
        await assessment.after_inventory(factory, AGENT, changed=True, client_factory=client_factory(LabSources()))
        findings = by_cve(await rows(factory, VulnFinding, agent_id=AGENT))
        assert findings[("proftpd", "CVE-2015-3306")].verification == "PRECONDITIONS_VERIFIED"
        assert findings[("unrealircd", "CVE-2010-2075")].preconditions[0]["type"] == "modified_distribution"
        weak = await rows(factory, HostWeakness, agent_id=AGENT)
        assert any(w.kind == "SUSPICIOUS_CODE" for w in weak)
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
        await engine.dispose()
