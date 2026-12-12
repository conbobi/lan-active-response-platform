"""Offline run of the Q&A benchmark (tests/eval/qa_benchmark.yaml): no Ollama, the model always fails.

Thresholds of the three-tier spec: intent recognition ≥ 95 %, no wrong numbers or wording in tier-1 answers,
no error on negation pairs and trap questions, tier-1 answers under a second, no action ever created.
"""
from __future__ import annotations

import asyncio
from collections import Counter

import pytest

from tests.eval.qa_benchmark import STRICT_TAGS, load_items, print_report, run, summarize

REQUIRED_TAGS = {"normal", "unaccented", "abbreviation", "negation", "compound", "followup", "trap", "free"}


def test_benchmark_has_at_least_40_questions_covering_every_kind():
    items = load_items()
    assert len(items) >= 40
    tags = Counter(t for i in items for t in i.get("tags", []))
    assert REQUIRED_TAGS <= set(tags), REQUIRED_TAGS - set(tags)
    ids = {i["id"] for i in items}
    assert all(i["previous"] in ids for i in items if i.get("previous"))
    for item in items:
        assert item.get("expect") or item.get("expect_includes"), item["id"]


@pytest.fixture(scope="module")
def offline_report():
    return asyncio.run(run(load_items(), live=False))


def test_offline_benchmark_meets_the_thresholds(offline_report):
    print_report(offline_report)
    summary = summarize(offline_report)
    assert summary["recognition_accuracy"] >= 0.95, summary["failed"]
    assert summary["wrong_answers"] == []
    assert summary["strict_errors"] == []
    assert summary["tier1_max_seconds"] < 1.0
    assert not any(summary["side_effects"].values())


def test_negation_pairs_and_traps_are_all_right(offline_report):
    wrong = [(r["id"], r["problems"]) for r in offline_report["rows"] if STRICT_TAGS & set(r["tags"]) and not r["ok"]]
    assert wrong == []


def test_free_form_questions_are_left_to_the_model(offline_report):
    free = [r for r in offline_report["rows"] if "free" in r["tags"]]
    assert free and all(r["tier"] != "1" for r in free)
