"""Part B step 9: SYN-flood / syn_protect background knowledge is present and retrievable.

These cover the knowledge added for the ddos_syn_flood scenario:
 - the denial_of_service category exists,
 - the triage SOP for the ddos rule is wired (what triage actually cites), and
 - the internal runbook chunks are indexed in the knowledge base with the right category and tags.
"""
from app.services.ai.knowledge.contracts import KNOWLEDGE_CATEGORIES
from app.services.ai.knowledge.kb_store import knowledge_base
from app.services.ai.knowledge.triage_retriever import SOPS


def test_denial_of_service_category_registered():
    assert "denial_of_service" in KNOWLEDGE_CATEGORIES


def test_ddos_rule_has_a_triage_sop():
    # retrieve_references() cites SOPS keyed by (rule_id, rule_version); ddos incidents are risk:2.
    sop = SOPS.get(("ddos_syn_flood", "risk:2"))
    assert sop is not None, "no SOP wired for the ddos_syn_flood rule"
    doc_id, technique, excerpt = sop
    assert doc_id == "ddos-syn-flood"
    assert technique is None  # DoS techniques are absent from the bundled MITRE data
    # The measured limitation must be stated: effective for few real sources, not for spoofed sources.
    assert "syn_protect" in excerpt
    assert "giả mạo" in excerpt


def test_ddos_runbook_indexed_with_measured_limit():
    chunks = [c for c in knowledge_base.by_attack_id("T1499.001")
              if c.source_id == "larp-runbooks" and "ddos-syn-flood" in c.chunk_id]
    assert chunks, "ddos-syn-flood runbook not indexed under T1499.001"
    assert all(c.category in KNOWLEDGE_CATEGORIES for c in chunks)
    assert any(c.category == "denial_of_service" for c in chunks)
    # The spoofed-source limitation of syn_protect is documented somewhere in the runbook body.
    joined = "\n".join(c.text for c in chunks)
    assert "syn_protect" in joined and "spoof" in joined.lower()
