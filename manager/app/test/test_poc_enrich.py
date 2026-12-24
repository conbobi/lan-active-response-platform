"""PHASE 2 unit tests: PoC-corpus parsing, provenance, and the default-OFF flag gate.

Uses tiny local fixtures (no network). The live tests against the real SigmaHQ / nuclei-templates /
ExploitDB clones are run separately against the deployed Manager.
"""
import os

import pytest

from app.services.ai import rule_assistant as RA
from app.services.ai import rule_ir
from app.services.cve_agent import incident_binding as IB
from app.services.cve_agent import job_worker as JW
from app.services.cve_agent import poc_corpus as PC

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "poc_corpora")


def test_flag_default_off(monkeypatch):
    monkeypatch.delenv("AI_CVE_POC_ENRICH_ENABLED", raising=False)
    assert JW._poc_enrich_enabled() is False
    monkeypatch.setenv("AI_CVE_POC_ENRICH_ENABLED", "true")
    assert JW._poc_enrich_enabled() is True
    monkeypatch.setenv("AI_CVE_POC_ENRICH_ENABLED", "off")
    assert JW._poc_enrich_enabled() is False


def test_sigmahq_lookup_and_intent_compiles_runnable_attributed():
    hits = PC.sigmahq_rules_for_cve(FIX, "CVE-2099-10001")
    assert hits and hits[0]["engine_supported"] is True
    intent = PC.intent_from_sigma_rule(hits[0]["rule"], hits[0]["path"])
    assert rule_ir.validate_ir(intent) == []
    assert RA.questions(intent) == []
    assert "testsvc" in intent["parent"]
    _, rule = RA.compile_rule(
        intent, description="x",
        reference={"id": hits[0]["id"], "author": hits[0]["author"],
                   "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-10001"})
    assert rule["related"][0]["type"] == "derived"
    assert rule["license"] == "DRL-1.1"
    assert "Test Author" in rule["author"]


def test_nuclei_parse_scrubs_volatile_and_is_not_engine_runnable():
    art = PC.nuclei_template_for_cve(FIX, "CVE-2099-20002")
    assert art is not None
    assert art["method"] in ("GET", "POST")
    joined = " ".join(art["uris"])
    assert "{{" not in joined
    assert "randstr" not in joined
    assert "oast.online" not in joined
    assert "10.10.10.10" not in joined
    assert "99533888" not in joined
    assert art["dropped_volatile"]
    text, meta = PC.nuclei_web_draft(art, "CVE-2099-20002")
    assert meta is not None and meta["engine_supported"] is False
    assert "webserver" in text


def test_exploitdb_lookup_exact_no_substring_false_match():
    long_refs = PC.exploitdb_refs_for_cve(FIX, "CVE-2099-30003")
    assert {r["edb_id"] for r in long_refs} == {"90003"}
    short_refs = PC.exploitdb_refs_for_cve(FIX, "CVE-2099-3000")
    assert {r["edb_id"] for r in short_refs} == {"90004"}


def test_enrich_prefers_sigmahq_with_full_provenance():
    poc = IB.enrich_from_poc("CVE-2099-10001", cache_dir=FIX)
    assert poc["status"] == "ok" and poc["mode"] == "sigmahq"
    assert poc["intent"] and RA.questions(poc["intent"]) == []
    assert poc["reference"]["id"]
    assert all(p.get("source_type") and p.get("source_ref") for p in poc["provenance"])
    assert any(p["source_type"] == "sigmahq" for p in poc["provenance"])


def test_enrich_nuclei_only_is_reference_draft_labelled_unverified():
    poc = IB.enrich_from_poc("CVE-2099-20002", cache_dir=FIX)
    assert poc["status"] == "ok" and poc["mode"] == "nuclei"
    assert poc["web_draft"]["engine_supported"] is False
    assert "CHƯA xác minh" in poc["label"]
    assert any(p["source_type"] == "poc" for p in poc["provenance"])


def test_enrich_not_found_for_unknown_cve():
    assert IB.enrich_from_poc("CVE-1900-00001", cache_dir=FIX)["status"] == "not_found"


def test_build_provenance_poc_not_bound_verification_is_null_honest():
    poc = IB.enrich_from_poc("CVE-2099-10001", cache_dir=FIX)
    intent = poc["intent"]
    _, rule = RA.compile_rule(intent, description="x", reference=poc["reference"])
    prov = JW._build_provenance(None, intent, rule, "x", "CVE-2099-10001", poc=poc)
    assert prov["bound"] is False and prov["poc_enriched"] is True
    assert prov["verification"]["core"]["matched"] is None
    assert prov["verification"]["core"]["reason"] == "no_incident_to_verify"
    assert prov["rationale"]
    assert all(p.get("source_type") and p.get("source_ref") for p in prov["provenance"])


def test_build_provenance_generic_unchanged_when_poc_none():
    intent = {"platform": "linux", "parent": ["nginx"], "parent_hint": None,
              "child": ["sh"], "command": [], "chaining": False,
              "severity": "high", "mitre": [], "title": None}
    _, rule = RA.compile_rule(intent, description="x")
    prov = JW._build_provenance(None, intent, rule, "x", "CVE-2099-99999", poc=None)
    assert prov["bound"] is False and not prov.get("poc_enriched")
    assert "CHƯA xác minh" in prov["label"]
    assert prov["verification"]["core"]["matched"] is None


def test_repo_status_and_update_corpora_shape():
    assert callable(PC.update_corpora)
    st = PC.repo_status(FIX, "sigma")
    assert st["repo"] == "sigma" and st["available"] is True
