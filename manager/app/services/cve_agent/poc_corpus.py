"""PHASE 2: local PoC corpora for enriching a bare-CVE rule that has no incident yet.

Everything here parses files already cloned on this machine (git clone --depth 1 + on-demand
git pull). Nothing is fetched at request time, so there is no network/API call and no 403 at
lookup. Each artifact is kept paired with its source (repo + file path + commit/pulled-at) so
every rule element that comes from here traces back to a real file, never a guess.

Priority (quality over quantity): SigmaHQ is checked first to reuse an existing expert rule
(dedup/reference) and mine a runnable core intent; nuclei-templates give a structured web
request fingerprint; ExploitDB is read as metadata only (files_exploits.csv), never by parsing
exploit code.

The LARP Detection Engine only runs process/endpoint/network/file Sigma; it does NOT run
webserver logsource. A nuclei-derived web rule is therefore produced as a reference draft
flagged engine_supported=False, never passed off as a runnable LARP detection.

Top-level imports are stdlib only, so update_corpora() can run on the host (no app deps / no
PyYAML) to clone or pull; yaml and sigma_runtime are imported lazily inside the parsers.
"""
from __future__ import annotations

import csv
import os
import re
import subprocess
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_CACHE_DIR = "/poc_corpora"
_NS = uuid.UUID("7c2f0a4e-9b1d-5e6a-8f33-2b1c0d4e5f60")

# repo name -> (clone url, sparse cone). Shallow + blobless + sparse keeps each clone small.
REPOS: Dict[str, Tuple[str, List[str]]] = {
    "sigma": ("https://github.com/SigmaHQ/sigma.git",
              ["rules", "rules-emerging-threats", "rules-threat-hunting"]),
    "nuclei-templates": ("https://github.com/projectdiscovery/nuclei-templates.git",
                         ["http/cves"]),
    "exploitdb": ("https://gitlab.com/exploit-database/exploitdb.git",
                  ["files_exploits.csv"]),
}

_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_PLACEHOLDER = re.compile(r"\{\{[^}]*\}\}")
_BOUNDARY = re.compile(r"-{2,}[\w-]*\d{6,}[\w-]*")
_INTERACTSH = re.compile(
    r"[\w.-]*(?:oast\.(?:live|site|online|fun|pro|me)|interact\.sh|burpcollaborator\.net|oastify\.com)", re.I)
_METHOD_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)", re.I)


def _cve_token(cve: str) -> "re.Pattern[str]":
    return re.compile(r"(?<![0-9-])" + re.escape(cve) + r"(?![0-9])", re.I)


def resolve_cache_dir(cache_dir: Optional[str] = None) -> str:
    return cache_dir or os.getenv("AI_CVE_POC_CACHE_DIR") or DEFAULT_CACHE_DIR


def _read_commit(repo_path: str) -> Optional[str]:
    """Short commit of a clone, read straight from .git (no git binary, works on a read-only mount)."""
    try:
        with open(os.path.join(repo_path, ".git", "HEAD"), encoding="utf-8") as fh:
            head = fh.read().strip()
    except Exception:
        return None
    if head.startswith("ref:"):
        ref = head[4:].strip()
        try:
            loose = os.path.join(repo_path, ".git", ref)
            if os.path.exists(loose):
                with open(loose, encoding="utf-8") as fh:
                    return (fh.read().strip()[:10]) or None
            packed = os.path.join(repo_path, ".git", "packed-refs")
            if os.path.exists(packed):
                with open(packed, encoding="utf-8") as fh:
                    for line in fh:
                        parts = line.split()
                        if len(parts) == 2 and parts[1] == ref:
                            return parts[0][:10]
        except Exception:
            return None
        return None
    if re.fullmatch(r"[0-9a-f]{7,40}", head):
        return head[:10]
    return None


def repo_status(cache_dir: Optional[str], name: str) -> Dict[str, Any]:
    cache_dir = resolve_cache_dir(cache_dir)
    path = os.path.join(cache_dir, name)
    pulled_at = None
    for probe in (os.path.join(path, ".git", "HEAD"), path):
        try:
            if os.path.exists(probe):
                pulled_at = datetime.fromtimestamp(os.path.getmtime(probe), timezone.utc).date().isoformat()
                break
        except Exception:
            continue
    return {"repo": name, "commit": _read_commit(path), "pulled_at": pulled_at,
            "available": os.path.isdir(path)}


def _source_ref(name: str, rel_path: Any, commit: Optional[str], extra: str = "") -> str:
    tail = (" @ " + commit) if commit else ""
    out = name + " · " + str(rel_path) + tail
    return out + (" · " + extra if extra else "")


def _git(args: List[str], cwd: Optional[str] = None, timeout: int = 900) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)


def update_corpora(cache_dir: Optional[str] = None, repos: Optional[List[str]] = None) -> Dict[str, Any]:
    """Run ON THIS MACHINE (host, has internet) on demand: shallow+sparse clone a repo if missing,
    else ff-only pull. Deliberately NOT scheduled as a heavy background cron. Returns per-repo status.
    """
    cache_dir = resolve_cache_dir(cache_dir)
    os.makedirs(cache_dir, exist_ok=True)
    out: Dict[str, Any] = {}
    for name in (repos or list(REPOS)):
        if name not in REPOS:
            out[name] = {"status": "unknown_repo"}
            continue
        url, cone = REPOS[name]
        path = os.path.join(cache_dir, name)
        try:
            if not os.path.isdir(os.path.join(path, ".git")):
                res = _git(["clone", "--filter=blob:none", "--depth", "1", "--sparse", url, path])
                if res.returncode != 0:
                    out[name] = {"status": "error", "error": (res.stderr or res.stdout)[-200:]}
                    continue
                _git(["sparse-checkout", "set", *cone], cwd=path)
            else:
                _git(["sparse-checkout", "set", *cone], cwd=path)
                _git(["pull", "--depth", "1", "--ff-only"], cwd=path)
            st = repo_status(cache_dir, name)
            st["status"] = "ok"
            out[name] = st
        except Exception as exc:  # noqa: BLE001
            out[name] = {"status": "error", "error": str(exc)[:200]}
    return out


def sigmahq_rules_for_cve(cache_dir: Optional[str], cve_id: str) -> List[Dict[str, Any]]:
    """Every SigmaHQ rule whose text names this CVE, parsed, ranked so engine-runnable
    process_creation rules come first. engine_supported is the LARP engine's own verdict."""
    import yaml
    from app.services.detection import sigma_runtime

    cache_dir = resolve_cache_dir(cache_dir)
    base = os.path.join(cache_dir, "sigma")
    if not os.path.isdir(base):
        return []
    cve = (cve_id or "").upper().strip()
    token = _cve_token(cve)
    commit = _read_commit(base)
    hits: List[Dict[str, Any]] = []
    for sub in ("rules", "rules-emerging-threats", "rules-threat-hunting"):
        root = os.path.join(base, sub)
        if not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.endswith((".yml", ".yaml")):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    with open(fp, encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except Exception:
                    continue
                if not token.search(text):
                    continue
                try:
                    rule = yaml.safe_load(text)
                except Exception:
                    continue
                if not isinstance(rule, dict) or not isinstance(rule.get("detection"), dict):
                    continue
                supported, reason = sigma_runtime.check_support(rule)
                hits.append({
                    "repo": "sigma", "path": os.path.relpath(fp, base), "commit": commit,
                    "id": rule.get("id"), "title": rule.get("title"), "author": rule.get("author"),
                    "level": rule.get("level"), "references": list(rule.get("references") or []),
                    "logsource": rule.get("logsource") or {}, "tags": list(rule.get("tags") or []),
                    "rule": rule, "engine_supported": bool(supported), "support_reason": reason,
                })
    hits.sort(key=lambda h: (h["engine_supported"],
                             "process_creation" in str((h["logsource"] or {}).get("category") or "")),
              reverse=True)
    return hits


def intent_from_sigma_rule(rule: Dict[str, Any], path_hint: str = "") -> Optional[Dict[str, Any]]:
    """RuleIR-shaped intent mined BY CODE from a SigmaHQ process_creation rule's selection, so the
    compiled LARP rule is grounded on (and attributed to) the expert rule. Returns None when the
    rule is not a parent->child process rule representable as one selection."""
    ls = rule.get("logsource") or {}
    if "process_creation" not in str(ls.get("category") or "").lower():
        return None
    product = str(ls.get("product") or "").lower()
    platform = product if product in ("linux", "windows") else None
    if platform is None:
        if "/windows/" in path_hint:
            platform = "windows"
        elif "/linux/" in path_hint:
            platform = "linux"
    detection = rule.get("detection") or {}
    parents: List[str] = []
    children: List[str] = []
    for name, block in detection.items():
        if name == "condition" or str(name).startswith("filter") or str(name).startswith("timeframe"):
            continue
        for mapping in (block if isinstance(block, list) else [block]):
            if not isinstance(mapping, dict):
                continue
            for key, val in mapping.items():
                field = str(key).split("|")[0].strip().lower()
                vals = val if isinstance(val, list) else [val]
                names: List[str] = []
                for v in vals:
                    b = os.path.basename(str(v).replace("\\", "/")).strip().strip("/").lower()
                    b = re.sub(r"\.exe$", "", b)
                    if b and b != "*":
                        names.append(b)
                if field in ("parentimage", "parentprocessname"):
                    parents += names
                elif field in ("image", "processname"):
                    children += names
    parents = list(dict.fromkeys(parents))
    children = list(dict.fromkeys(children))[:8]
    if not parents or not children:
        return None
    level = str(rule.get("level") or "high").lower()
    sev = {"informational": "low", "low": "low", "medium": "medium",
           "high": "high", "critical": "critical"}.get(level, "high")
    mitre: List[str] = []
    for t in (rule.get("tags") or []):
        m = re.search(r"attack\.(t\d{4}(?:\.\d{3})?)", str(t), re.I)
        if m and m.group(1).upper() not in mitre:
            mitre.append(m.group(1).upper())
    return {"platform": platform, "parent": parents, "parent_hint": None,
            "child": children, "command": [], "chaining": False,
            "severity": sev, "mitre": mitre[:3], "title": None}


def _is_volatile(raw: Any) -> bool:
    s = str(raw or "")
    return bool(_PLACEHOLDER.search(s) or _IPV4.search(s) or _INTERACTSH.search(s) or _BOUNDARY.search(s))


def _scrub(raw: Any) -> str:
    s = str(raw or "")
    s = _PLACEHOLDER.sub("", s)
    s = _INTERACTSH.sub("", s)
    s = _IPV4.sub("", s)
    s = _BOUNDARY.sub("", s)
    return s.strip()


def nuclei_template_for_cve(cache_dir: Optional[str], cve_id: str) -> Optional[Dict[str, Any]]:
    """The HTTP request fingerprint of a CVE from nuclei-templates: method + request path(s), with
    volatile values (placeholders, IPs, interactsh, multipart boundaries) scrubbed and recorded."""
    import yaml

    cache_dir = resolve_cache_dir(cache_dir)
    base = os.path.join(cache_dir, "nuclei-templates")
    if not os.path.isdir(base):
        return None
    cve = (cve_id or "").upper().strip()
    commit = _read_commit(base)
    year = cve.split("-")[1] if cve.count("-") >= 2 else ""
    root = os.path.join(base, "http", "cves")
    target = None
    direct = os.path.join(root, year, cve + ".yaml")
    if os.path.exists(direct):
        target = direct
    elif os.path.isdir(root):
        want = {(cve + ".yaml").upper(), (cve + ".yml").upper()}
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                if fn.upper() in want:
                    target = os.path.join(dirpath, fn)
                    break
            if target:
                break
    if not target:
        return None
    try:
        with open(target, encoding="utf-8", errors="replace") as fh:
            tpl = yaml.safe_load(fh)
    except Exception:
        return None
    if not isinstance(tpl, dict):
        return None
    info = tpl.get("info") or {}
    meta = info.get("metadata") or {}
    http = tpl.get("http") or tpl.get("requests") or []
    method: Optional[str] = None
    uris: List[str] = []
    dropped: List[str] = []
    for entry in (http if isinstance(http, list) else [http]):
        if not isinstance(entry, dict):
            continue
        if entry.get("method") and not method:
            method = str(entry["method"]).upper()
        for p in (entry.get("path") or []):
            if _is_volatile(p):
                dropped.append(str(p)[:120])
            uri = re.sub(r"^https?://[^/]*", "", _scrub(p)).split("#", 1)[0].strip()
            if uri and uri not in uris:
                uris.append(uri[:200])
        for raw in (entry.get("raw") or []):
            lines = [ln for ln in str(raw).splitlines() if ln.strip()]
            if not lines:
                continue
            m = _METHOD_RE.match(lines[0].strip())
            if m:
                method = method or m.group(1).upper()
                if _is_volatile(m.group(2)):
                    dropped.append(m.group(2)[:120])
                uri = _scrub(m.group(2)).split("#", 1)[0].strip()
                if uri and uri not in uris:
                    uris.append(uri[:200])
    return {"repo": "nuclei-templates", "path": os.path.relpath(target, base), "commit": commit,
            "name": info.get("name"), "author": info.get("author"),
            "severity": str(info.get("severity") or "high").lower(),
            "product": meta.get("product") or meta.get("vendor"),
            "method": method, "uris": uris[:6], "dropped_volatile": dropped[:8]}


def nuclei_web_draft(art: Dict[str, Any], cve_id: str) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    """A webserver-logsource Sigma draft from the nuclei request fingerprint. The LARP engine does
    not run webserver logsource, so check_support returns False -- this is a reference draft only."""
    import yaml
    from app.services.detection import sigma_runtime

    cve = (cve_id or "").upper().strip()
    sel: Dict[str, Any] = {}
    uris = [u for u in (art.get("uris") or []) if u]
    if uris:
        sel["cs-uri-query|contains"] = uris
    if art.get("method"):
        sel["cs-method"] = art["method"]
    if not sel:
        return None, None
    level = art.get("severity") if art.get("severity") in ("low", "medium", "high", "critical") else "high"
    rule: Dict[str, Any] = {
        "title": ("[" + cve + "] " + str(art.get("name") or "web exploit attempt"))[:255],
        "id": str(uuid.uuid5(_NS, cve + "|" + str(art.get("path")))),
        "status": "experimental",
        "description": ("Dau hieu HTTP request khai thac " + cve + " rut tu nuclei-templates ("
                        + str(art.get("path")) + "). LUU Y: logsource webserver -- Detection Engine cua LARP "
                        "chua chay log web (chi process/endpoint/network/file); day la rule tham khao.")[:500],
        "references": ["https://nvd.nist.gov/vuln/detail/" + cve],
        "logsource": {"category": "webserver"},
        "detection": {"selection": sel, "condition": "selection"},
        "level": level,
    }
    if art.get("product"):
        rule["logsource"]["product"] = str(art["product"])
    supported, reason = sigma_runtime.check_support(rule)
    text = yaml.safe_dump(rule, sort_keys=False, allow_unicode=True)
    return text, {"rule": rule, "engine_supported": bool(supported), "support_reason": reason}


def exploitdb_refs_for_cve(cache_dir: Optional[str], cve_id: str, limit: int = 5) -> List[Dict[str, Any]]:
    """Metadata rows from files_exploits.csv whose codes column names this CVE. No exploit code is parsed."""
    cache_dir = resolve_cache_dir(cache_dir)
    repo = os.path.join(cache_dir, "exploitdb")
    csv_path = os.path.join(repo, "files_exploits.csv")
    if not os.path.exists(csv_path):
        return []
    cve = (cve_id or "").upper().strip()
    commit = _read_commit(repo)
    token = _cve_token(cve)
    refs: List[Dict[str, Any]] = []
    try:
        with open(csv_path, encoding="utf-8", errors="replace", newline="") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                codes = str(row.get("codes") or "")
                if cve not in codes.upper() or not token.search(codes):
                    continue
                refs.append({"repo": "exploitdb", "commit": commit, "edb_id": row.get("id"),
                             "file": row.get("file"), "description": row.get("description"),
                             "author": row.get("author"), "type": row.get("type"),
                             "platform": row.get("platform"), "date": row.get("date_published"),
                             "source_url": row.get("source_url")})
                if len(refs) >= limit:
                    break
    except Exception:
        return refs
    return refs


__all__ = [
    "REPOS", "DEFAULT_CACHE_DIR", "resolve_cache_dir", "repo_status", "update_corpora",
    "sigmahq_rules_for_cve", "intent_from_sigma_rule", "nuclei_template_for_cve",
    "nuclei_web_draft", "exploitdb_refs_for_cve",
]


if __name__ == "__main__":
    import json as _json
    import sys as _sys
    print(_json.dumps(update_corpora(_sys.argv[1] if len(_sys.argv) > 1 else None),
                      ensure_ascii=False, indent=2))
