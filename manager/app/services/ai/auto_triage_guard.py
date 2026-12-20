"""Process-local cooldown that stops bursty evidence aggregation from firing repeated automatic
triage (and repeated model calls) for the same incident within a short window.

Complements the content-reuse layer in ai_triage_service: content reuse handles the case where the
evidence is unchanged (same evidence_version); this cooldown handles the case where evidence_version
keeps changing every second during an active attack, which content reuse cannot catch.

Rules:
- Only automatic triggers (_run_ai_triage, _safe_trigger_ai_triage) consult this. Manual
  "Làm mới"/regenerate never passes through here, so analyst-initiated analysis is never blocked.
- A strictly higher severity than the last auto-triage of this incident always proceeds
  (escalation, e.g. up to CRITICAL, must be analysed).
- The Manager runs a single worker, so a process-local dict is sufficient (same pattern as
  TriageQueue). State is best-effort and resets on restart.
"""
from __future__ import annotations

import logging
import os
import time
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
_DEFAULT_COOLDOWN_SECONDS = 120

# incident_id -> (last_auto_triage_monotonic, highest_severity_rank_seen)
_last_auto: Dict[str, Tuple[float, int]] = {}


def cooldown_seconds() -> int:
    """AI_AUTO_TRIAGE_COOLDOWN_SECONDS, default 120. A value <= 0 disables the cooldown."""
    try:
        return int(os.getenv("AI_AUTO_TRIAGE_COOLDOWN_SECONDS", str(_DEFAULT_COOLDOWN_SECONDS)))
    except (TypeError, ValueError):
        return _DEFAULT_COOLDOWN_SECONDS


def _rank(severity) -> int:
    value = getattr(severity, "value", severity)
    return _SEVERITY_RANK.get(str(value).lower(), _SEVERITY_RANK["medium"])


def should_skip_auto_triage(incident_id: str, severity, *, now: Optional[float] = None) -> bool:
    """True => skip this automatic triage: the incident was auto-triaged within the cooldown and has
    not escalated to a higher severity. False => proceed, and the moment/severity are recorded so the
    next call measures from here. Escalation above the highest severity seen always returns False."""
    cooldown = cooldown_seconds()
    rank = _rank(severity)
    moment = time.monotonic() if now is None else now
    prev = _last_auto.get(incident_id)
    if cooldown > 0 and prev is not None:
        prev_ts, prev_rank = prev
        if moment - prev_ts < cooldown and rank <= prev_rank:
            logger.info(
                "Auto-triage cooldown skip incident=%s severity=%s (within %ss, no escalation)",
                incident_id, str(getattr(severity, "value", severity)).lower(), cooldown,
            )
            return True
    highest = rank if prev is None else max(rank, prev[1])
    _last_auto[incident_id] = (moment, highest)
    return False


def reset(incident_id: Optional[str] = None) -> None:
    """Clear cooldown state. No argument clears everything (used by tests)."""
    if incident_id is None:
        _last_auto.clear()
    else:
        _last_auto.pop(incident_id, None)
