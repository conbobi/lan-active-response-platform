"""Content-keyed reuse for the slow rule-generation model call (Part C).

The assistant intent extraction and the CTI Sigma generation are pure functions of their
(model + system prompt + output schema + user prompt): the same input yields the same output,
so a repeated request — regenerating the same rule during a demo, or re-sending the same CTI
report — can reuse the previous model output and skip a ~20s CPU generation.

This never weakens the pipeline. It caches only the model output; the deterministic steps that
follow (Sigma compile, Agent B statistical validation, the dry-run, and the human approval step)
still run on every create. A cache hit changes how fast the draft appears, not whether it is
validated.

Scope: the cache key includes the system prompt and the JSON schema, so editing either changes
the key and no stale draft is reused. Keys never include incident state, time, PID or any
per-run value — only the request text — so this is safe to share across runs. In-memory and
process-local: it is a within-session speedup, cleared on restart; it is not a persistence layer.
"""
import copy
import hashlib
import json
import os
import time
from collections import OrderedDict
from typing import Any

_TTL_SECONDS = int(os.getenv("AI_RULE_CACHE_TTL", str(7 * 24 * 3600)))
_MAX_ENTRIES = int(os.getenv("AI_RULE_CACHE_MAX", "256"))
_store: "OrderedDict[str, tuple[float, Any]]" = OrderedDict()
hits = 0
misses = 0


def enabled() -> bool:
    """On by default; set AI_RULE_CACHE=false to force a fresh model call every time."""
    return os.getenv("AI_RULE_CACHE", "true").strip().lower() != "false"


def make_key(model: str, system: str, schema: Any, prompt: str) -> str:
    blob = json.dumps({"m": model, "s": system, "schema": schema, "p": prompt},
                      sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def get(key: str) -> Any | None:
    global hits, misses
    if not enabled():
        return None
    item = _store.get(key)
    if item is None:
        misses += 1
        return None
    stamped, value = item
    if time.monotonic() - stamped > _TTL_SECONDS:
        _store.pop(key, None)
        misses += 1
        return None
    _store.move_to_end(key)
    hits += 1
    return copy.deepcopy(value)


def put(key: str, value: Any) -> None:
    if not enabled():
        return
    _store[key] = (time.monotonic(), copy.deepcopy(value))
    _store.move_to_end(key)
    while len(_store) > _MAX_ENTRIES:
        _store.popitem(last=False)


def clear() -> None:
    global hits, misses
    _store.clear()
    hits = misses = 0
