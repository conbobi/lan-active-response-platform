"""PHASE 1: bind a harvest rule to a REAL incident's observed event, with per-element provenance.

Every artifact pulled from an incident is kept paired with WHERE it came from (incident id + evidence
field + pid), so each field the compiled rule carries traces back to a real observation, never a guess.
The detection fields are assembled HERE by code from the stored event (the model only ever writes prose),
and a self-check replays the compiled Sigma against the incident's own event through the Detection Engine's
OWN matcher, so "verified on inc_xxx" is a real result and not a claim.
"""
from __future__ import annotations

import posixpath
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import select

from app.models.incident import Incident
from app.models.vuln_intel import VulnFinding
from app.services.detection import sigma_runtime

# Reverse-shell / RCE command idioms. A token is kept ONLY when it literally appears in the real command
# line, so the sig layer stays grounded; the generic ones ("exec ", "/bin/sh") are deliberately excluded to
# avoid a layer that fires on benign command lines.
_IDIOMS: Tuple[str, ...] = (
    "AB;",                       # UnrealIRCd CVE-2010-2075 DEBUG3_DOLOG_SYSTEM backdoor marker
    "IO::Socket", "perl -MIO", "-MIO",     # perl reverse shell
    "/dev/tcp/", "/dev/udp/",              # bash reverse shell
    "sh -i", "bash -i",                    # interactive shell
    "fsockopen", "pty.spawn", "pty.openpty", "socket.socket",
    "nc -e", "ncat -e", "mkfifo",
    "python -c", "python3 -c", "ruby -e", "base64 -d",
)
# Volatile values: never go in a rule token and are scrubbed before idiom matching so the rule survives the
# next attack from a different host/port.
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PORT = re.compile(r":\d{2,5}\b")
_LONGNUM = re.compile(r"\b\d{3,}\b")
_GENERIC = {"sh", "bash", "dash", "zsh", "ksh", "ash", "perl", "python", "python3", "node",
            "ruby", "php", "java", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
# CVE-description boilerplate to drop when mining product tokens; real service names (apache, ircd, ...)
# are deliberately NOT here. The parent-match gate below is what actually guards against noise tokens.
_STOPWORDS = {"the", "and", "that", "this", "with", "from", "which", "allows", "allow", "remote",
              "attacker", "attackers", "vulnerability", "before", "through", "version", "contains",
              "execute", "arbitrary", "code", "when", "have", "been", "certain", "distributed",
              "externally", "introduced", "unspecified", "vectors", "related", "earlier", "could",
              "cause", "denial", "service", "request", "requests", "server", "there", "also", "used"}


def _basename(path: Any) -> str:
    return posixpath.basename(str(path or "").replace("\\", "/")).strip()


def _suffix(path: Any) -> str:
    """Rule endswith anchor: '/basename' so '/opt/.../ircd' is matched but 'weircd' is not."""
    base = _basename(path)
    return ("/" + base) if base else ""


def _prov(rule_element: str, value: Any, source_type: str, source_ref: str) -> Dict[str, Any]:
    return {"rule_element": rule_element, "value": value, "source_type": source_type, "source_ref": source_ref}


def extract_command_idioms(cmdline: Any) -> Tuple[List[str], List[str]]:
    """Technical idioms literally present in the command line, with volatile values removed first.

    Returns (tokens_kept, volatile_values_dropped). Both lists are de-duplicated and order-stable.
    """
    cmd = str(cmdline or "")
    if not cmd.strip():
        return [], []
    dropped: List[str] = list(_IPV4.findall(cmd))
    dropped += [m.lstrip(":") for m in _PORT.findall(cmd)]
    scrubbed = _LONGNUM.sub("N", _PORT.sub(":N", _IPV4.sub("IP", cmd))).lower()
    tokens: List[str] = []
    for idiom in _IDIOMS:
        needle = idiom.lower()
        if needle and needle in scrubbed and idiom not in tokens:
            tokens.append(idiom)
    return tokens, list(dict.fromkeys(d for d in dropped if d))


def _evidence(incident: Any) -> Dict[str, Any]:
    ev = getattr(incident, "detection_evidence", None)
    return ev if isinstance(ev, dict) else {}


def extract_artifacts(incident: Any) -> Dict[str, Any]:
    """Pull the process-chain edge, command line, outbound socket and any dropped file from an incident's
    stored evidence, each paired with provenance. Returns {} when the incident has no groundable event."""
    ev = _evidence(incident)
    inc_id = getattr(incident, "id", None)
    proc = ev.get("process") if isinstance(ev.get("process"), dict) else {}
    parent = ev.get("parent") if isinstance(ev.get("parent"), dict) else None
    if parent is None:
        ancestry = ev.get("ancestry") if isinstance(ev.get("ancestry"), list) else []
        ppid = proc.get("parent_pid")
        parent = next((a for a in ancestry if isinstance(a, dict) and a.get("pid") == ppid and a.get("pid") not in (0, 1)), None)

    child_exe = str(proc.get("exe_path") or proc.get("exe") or "")
    child_name = str(proc.get("name") or _basename(child_exe))
    child_pid = proc.get("pid")
    cmdline = str(proc.get("cmdline") or "")
    parent_exe = str((parent or {}).get("exe_path") or (parent or {}).get("exe") or "")
    parent_name = str((parent or {}).get("name") or _basename(parent_exe))
    parent_pid = (parent or {}).get("pid")

    artifacts: List[Dict[str, Any]] = []
    provenance: List[Dict[str, Any]] = []
    chain: Optional[Dict[str, Any]] = None

    # A usable chain needs a real parent (not init/kernel) and a child.
    if parent_exe and (child_exe or child_name) and _basename(parent_exe) not in ("", "init", "systemd"):
        chain = {"parent_exe": parent_exe, "parent_name": parent_name, "parent_pid": parent_pid,
                 "child_exe": child_exe, "child_name": child_name, "child_pid": child_pid}
        provenance.append(_prov("ParentImage|endswith", _suffix(parent_exe) or parent_name,
                                "incident_event", str(inc_id) + " · evidence.parent.exe_path · pid=" + str(parent_pid)))
        provenance.append(_prov("Image|endswith", _suffix(child_exe) or ("/" + child_name),
                                "incident_event", str(inc_id) + " · evidence.process.exe_path · pid=" + str(child_pid)))
        artifacts.append({"kind": "process_chain", "parent": parent_exe or parent_name, "child": child_exe or child_name,
                          "parent_name": parent_name, "child_name": child_name})

    tokens, dropped = extract_command_idioms(cmdline)
    for tok in tokens:
        provenance.append(_prov("CommandLine|contains", tok, "incident_event",
                                str(inc_id) + " · evidence.process.cmdline · pid=" + str(child_pid)))
    if cmdline:
        artifacts.append({"kind": "command_line", "value": cmdline[:400], "tokens": tokens, "dropped_volatile": dropped})

    net = ev.get("network") if isinstance(ev.get("network"), dict) else None
    outbound: Optional[Dict[str, Any]] = None
    if net and net.get("direction") == "outbound" and net.get("dst_ip"):
        outbound = {"dst_ip": net.get("dst_ip"), "dst_port": net.get("dst_port"),
                    "process_name": net.get("process_name"), "attribution": net.get("attribution")}
        artifacts.append({"kind": "outbound", **outbound})
        # Recorded as evidence only: the attacker IP:port are volatile and are NOT placed in the rule.
        provenance.append(_prov("evidence.outbound (volatile — not a rule field)",
                                str(net.get("dst_ip")) + ":" + str(net.get("dst_port")), "incident_event",
                                str(inc_id) + " · evidence.network · pid=" + str(net.get("pid"))))

    dropped_file: Optional[str] = None
    fileobj = ev.get("file") if isinstance(ev.get("file"), dict) else None
    fpath = fileobj.get("path") if fileobj else None
    if fpath:
        dropped_file = str(fpath)
        artifacts.append({"kind": "dropped_file", "path": dropped_file})
        provenance.append(_prov("TargetFilename|endswith", _suffix(dropped_file), "incident_event",
                                str(inc_id) + " · evidence.file.path"))

    if not chain and not tokens:
        return {}
    return {
        "incident_id": inc_id,
        "chain": chain,
        "command_line": cmdline,
        "command_tokens": tokens,
        "dropped_volatile": dropped,
        "outbound": outbound,
        "dropped_file": dropped_file,
        "artifacts": artifacts,
        "provenance": provenance,
    }


def build_core_intent(artifacts: Dict[str, Any], base_intent: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Detection intent whose parent/child come from the incident's real chain; platform/severity kept from
    the CVE-derived base intent. Compiles to the broad, durable core (ParentImage + Image)."""
    base = base_intent or {}
    chain = artifacts.get("chain") or {}
    parent = chain.get("parent_name") or _basename(chain.get("parent_exe"))
    child = chain.get("child_name") or _basename(chain.get("child_exe"))
    return {
        "platform": (base.get("platform") or "linux"),
        "parent": [parent] if parent else [],
        "parent_hint": None,
        "child": [child] if child else [],
        "command": [],
        "chaining": False,
        "severity": (base.get("severity") or "high"),
        "mitre": list(base.get("mitre") or []),
        "title": None,
    }


def render_rationale(provenance: List[Dict[str, Any]], *, bound: bool = True) -> str:
    """Deterministic per-part citation text built from the provenance table (no model, no fabrication)."""
    if not provenance:
        return "Chưa có bảng nguồn."
    head = ("Mỗi thành phần của rule truy ngược về sự cố thật:" if bound
            else "Rule chung từ dữ liệu CVE (chưa có sự cố để đối chiếu):")
    lines = [head]
    for p in provenance:
        lines.append("- " + str(p.get("rule_element")) + " = " + str(p.get("value"))
                     + "  ⟵  " + str(p.get("source_type")) + ": " + str(p.get("source_ref")))
    return "\n".join(lines)


def event_from_artifacts(artifacts: Dict[str, Any]) -> Dict[str, Any]:
    """Normalised event rebuilt from the incident artifacts, for the detection self-check."""
    chain = artifacts.get("chain") or {}
    raw = {
        "exe": chain.get("child_exe"), "name": chain.get("child_name"),
        "parent_exe": chain.get("parent_exe"), "parent_name": chain.get("parent_name"),
        "cmdline": artifacts.get("command_line"),
        "pid": chain.get("child_pid") or 4149, "parent_pid": chain.get("parent_pid") or 1694,
    }
    return sigma_runtime.normalize_event(raw)


def verify_rule(rule_dict: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
    """Replay the compiled rule's single selection against one real event using the engine's own matcher."""
    detection = (rule_dict or {}).get("detection") or {}
    selection = detection.get("selection") or {}
    if not selection or not isinstance(event, dict):
        return {"matched": False, "reason": "no_selection_or_event", "fields": sorted(selection.keys())}
    try:
        matched = sigma_runtime.match_selection(selection, event)
    except Exception as exc:  # noqa: BLE001 - a self-check must never crash the pipeline
        return {"matched": False, "reason": "matcher_error:" + exc.__class__.__name__, "fields": sorted(selection.keys())}
    return {"matched": bool(matched), "fields": sorted(selection.keys())}


def falsepositives_for(parent_name: str, child_name: str) -> List[str]:
    """Honest admin cases a parent-to-child rule could also fire on."""
    p = parent_name or "dịch vụ"
    c = child_name or "shell"
    return [
        "Quản trị viên chạy script bảo trì/chẩn đoán được " + p + " gọi hợp lệ",
        "Công cụ giám sát hoặc healthcheck gọi " + c + " qua " + p + " theo lịch",
    ]


async def find_binding_incident(db, *, cve_id: Optional[str] = None, intent: Optional[Dict[str, Any]] = None,
                                incident_id: Optional[str] = None, within_days: int = 30, max_scan: int = 80):
    """The incident a rule should bind to: an explicit id, else the most recent incident whose stored chain
    is rooted in the exploited service (CVE affected package / intent parent). None -> fall back to generic."""
    if incident_id:
        return await db.get(Incident, incident_id)
    intent = intent or {}
    tokens: set = set()
    if cve_id:
        pkgs = list((await db.scalars(
            select(VulnFinding.source_package).where(VulnFinding.cve_id == cve_id).limit(40))).all())
        for pkg in pkgs:
            low = str(pkg or "").lower()
            base = _basename(low)
            if base and len(base) >= 3:
                tokens.add(base)
            for piece in re.split(r"[^a-z0-9]+", low):
                if len(piece) >= 4:
                    tokens.add(piece)
    for par in (intent.get("parent") or []):
        base = _basename(str(par).lower())
        if base and len(base) >= 3 and base not in _GENERIC:
            tokens.add(base)
    # The exploited service often appears only in the CVE description (no finding yet): mine product-like
    # tokens from its first clause and any KEV product/vendor. These are weak -- the PARENT-match gate below
    # is what decides binding, so boilerplate words that never name a process simply never match.
    if cve_id:
        from app.models.cve_agent import CveCache, KevCache
        cve_row = await db.get(CveCache, cve_id)
        kev_row = await db.get(KevCache, cve_id)
        blob = " ".join(filter(None, [
            (cve_row.description[:90] if cve_row and cve_row.description else ""),
            (kev_row.product if kev_row else ""), (kev_row.vendor if kev_row else "")]))
        for piece in re.split(r"[^a-z0-9]+", blob.lower()):
            if len(piece) >= 4 and piece not in _STOPWORDS and piece not in _GENERIC:
                tokens.add(piece)
    if not tokens:
        return None

    since = datetime.now(timezone.utc) - timedelta(days=within_days)
    rows = list((await db.scalars(
        select(Incident).where(Incident.created_at >= since)
        .order_by(Incident.created_at.desc()).limit(max_scan))).all())
    best = None
    best_score = 0
    best_parent = False
    for inc in rows:
        art = extract_artifacts(inc)
        chain = art.get("chain") if art else None
        if not chain:
            continue
        parent_hay = str(chain.get("parent_exe") or "").lower() + " " + str(chain.get("parent_name") or "").lower()
        hay = parent_hay + " " + str(chain.get("child_exe") or "").lower() + " " + str(art.get("command_line") or "").lower()
        in_parent = any(t in parent_hay for t in tokens)   # token in the PARENT = the exploited service itself
        score = sum(1 for t in tokens if t in hay) + (5 if in_parent else 0)
        if score > best_score:   # strictly greater keeps the most-recent on ties (rows are newest-first)
            best_score = score
            best = inc
            best_parent = in_parent
    # Only bind when the winning incident's ROOT process matches a CVE/service token; otherwise a generic
    # rule is safer than binding to an unrelated incident.
    return best if (best is not None and best_parent) else None


def _author_str(author: Any) -> Optional[str]:
    if isinstance(author, str):
        return author
    if isinstance(author, list):
        return ", ".join(str(a) for a in author if a)
    return None


def enrich_from_poc(cve_id: str, *, cache_dir: Optional[str] = None) -> Dict[str, Any]:
    """PHASE 2 — enrich a bare-CVE rule (no incident to bind) from local PoC corpora.

    Read-only: parses files already cloned on this machine (no network call at lookup). SigmaHQ is
    tried first to reuse/attribute an expert rule and mine a RUNNABLE core intent; then nuclei gives a
    web request fingerprint (reference only -- the LARP engine does not run webserver logsource); then
    ExploitDB metadata. Every provenance row carries source_type + source_ref (repo/file/commit), and
    verification stays null (reason: no incident to replay) -- never a faked pass.
    """
    from app.services.ai.rule_assistant import questions as _questions
    from app.services.cve_agent import poc_corpus as PC

    cve = (cve_id or "").upper().strip()
    cache_dir = PC.resolve_cache_dir(cache_dir)
    if not cve:
        return {"status": "not_found", "cve_id": cve_id, "cache_dir": cache_dir}

    edb = PC.exploitdb_refs_for_cve(cache_dir, cve)
    nuc = PC.nuclei_template_for_cve(cache_dir, cve)
    sig_hits = PC.sigmahq_rules_for_cve(cache_dir, cve)
    sources_seen = {"sigmahq": len(sig_hits), "nuclei": bool(nuc), "exploitdb": len(edb)}

    def _edb_prov() -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for r in edb:
            rows.append(_prov("reference:exploit-poc", r.get("file"), "poc",
                              PC._source_ref("exploitdb", r.get("file"), r.get("commit"),
                                             "EDB-" + str(r.get("edb_id")) + " · " + str(r.get("author") or "?"))))
        return rows

    def _nuclei_summary(n: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not n:
            return None
        return {"path": n.get("path"), "commit": n.get("commit"), "name": n.get("name"),
                "method": n.get("method"), "uris": n.get("uris"), "dropped_volatile": n.get("dropped_volatile")}

    base = {"status": "ok", "cve_id": cve, "cache_dir": cache_dir,
            "exploitdb": edb, "sources_seen": sources_seen}

    # 1) SigmaHQ (priority): reuse an expert rule, mine a runnable core intent grounded on + attributed to it.
    for h in sig_hits:
        intent = PC.intent_from_sigma_rule(h.get("rule") or {}, path_hint=str(h.get("path") or ""))
        if intent and intent.get("platform") and not _questions(intent):
            author = _author_str(h.get("author"))
            url = next((u for u in (h.get("references") or []) if isinstance(u, str) and u.startswith("http")), None)                 or ("https://nvd.nist.gov/vuln/detail/" + cve)
            ref = {"id": h.get("id"), "author": author, "url": url}
            sref = PC._source_ref("sigma", h.get("path"), h.get("commit"),
                                  "rule " + str(h.get("id")) + " · tác giả " + str(author or "?") + " (DRL-1.1)")
            prov = [
                _prov("logsource.product", intent["platform"], "sigmahq", sref),
                _prov("ParentImage|endswith", ["/" + p for p in intent["parent"]], "sigmahq", sref),
                _prov("Image|endswith", ["/" + c for c in intent["child"]], "sigmahq", sref),
            ] + _edb_prov()
            return {**base, "mode": "sigmahq", "intent": intent, "reference": ref,
                    "sigma_rule": {"id": h.get("id"), "title": h.get("title"), "author": author,
                                   "path": h.get("path"), "commit": h.get("commit"),
                                   "engine_supported": h.get("engine_supported"),
                                   "support_reason": h.get("support_reason"), "level": h.get("level")},
                    "provenance": prov, "nuclei": _nuclei_summary(nuc),
                    "label": "Rule lõi dựa trên rule SigmaHQ (ghi nguồn + tác giả, DRL-1.1) — CHƯA xác minh bằng sự cố"}

    if sig_hits:
        h = sig_hits[0]
        author = _author_str(h.get("author"))
        url = next((u for u in (h.get("references") or []) if isinstance(u, str) and u.startswith("http")), None)             or ("https://nvd.nist.gov/vuln/detail/" + cve)
        sref = PC._source_ref("sigma", h.get("path"), h.get("commit"),
                              "rule " + str(h.get("id")) + " · tác giả " + str(author or "?") + " (DRL-1.1)")
        prov = [_prov("reference:sigmahq-rule", h.get("id"), "sigmahq", sref)] + _edb_prov()
        return {**base, "mode": "sigmahq_reference", "intent": None,
                "reference": {"id": h.get("id"), "author": author, "url": url},
                "sigma_rule": {"id": h.get("id"), "title": h.get("title"), "author": author,
                               "path": h.get("path"), "commit": h.get("commit"),
                               "engine_supported": h.get("engine_supported"),
                               "support_reason": h.get("support_reason"), "level": h.get("level")},
                "provenance": prov, "nuclei": _nuclei_summary(nuc),
                "label": "Đã có rule SigmaHQ cho CVE này — tham chiếu, không sinh trùng (engine LARP chưa chạy rule gốc như hiện trạng)"}

    # 2) nuclei: HTTP request fingerprint -> reference web draft (engine does NOT run webserver logsource).
    if nuc:
        yaml_text, meta = PC.nuclei_web_draft(nuc, cve)
        prov = []
        if nuc.get("method"):
            prov.append(_prov("cs-method", nuc.get("method"), "poc",
                              PC._source_ref("nuclei-templates", nuc.get("path"), nuc.get("commit"), "method")))
        if nuc.get("uris"):
            prov.append(_prov("cs-uri-query|contains", nuc.get("uris"), "poc",
                              PC._source_ref("nuclei-templates", nuc.get("path"), nuc.get("commit"), "request path")))
        prov += _edb_prov()
        return {**base, "mode": "nuclei", "intent": None,
                "web_draft": ({"yaml": yaml_text, **meta} if meta else None),
                "provenance": prov, "nuclei": _nuclei_summary(nuc),
                "label": ("Dấu hiệu web rút từ nuclei-templates — THAM KHẢO; Detection Engine của LARP "
                          "chưa chạy log web (chỉ process/endpoint/network/file). CHƯA xác minh bằng sự cố")}

    # 3) ExploitDB metadata only.
    if edb:
        return {**base, "mode": "exploitdb", "intent": None, "provenance": _edb_prov(),
                "label": "Chỉ có metadata PoC trên ExploitDB (không rút được dấu hiệu phát hiện) — tham khảo"}

    return {"status": "not_found", "cve_id": cve, "cache_dir": cache_dir, "sources_seen": sources_seen}


__all__ = [
    "extract_command_idioms", "extract_artifacts", "build_core_intent", "render_rationale",
    "event_from_artifacts", "verify_rule", "falsepositives_for", "find_binding_incident", "enrich_from_poc",
]
