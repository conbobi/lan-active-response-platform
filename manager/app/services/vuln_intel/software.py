"""Software beyond the package manager: services, unmanaged applications (e.g. under /opt), Java dependencies.

Pipeline per Agent (each step is a Decision Trace stage when run from "Kiểm tra lỗ hổng ngay"):

  SERVICE_EXECUTABLE_MAPPING      listening socket → PID → executable (+ hash, user, bind address)
  PACKAGE_OWNERSHIP               executable → dpkg package, else unmanaged
  UNMANAGED_SOFTWARE_IDENTIFICATION  product identity from files (version header, pom.properties), never by running it
  PRODUCT_VERSION_VERIFICATION    an identity is used only with its evidence (file:line / pom.properties path)
  SOFTWARE_CVE_LOOKUP             NVD by exact CPE name (curated vendor:product), OSV by Maven coordinates
  AFFECTED_CONDITION_CHECK        CPE range re-evaluated locally, advisory prerequisites (modules, modified distribution)
  FALSE_POSITIVE_CHECK            rejections with their reason (range, advisory text, absent module, withdrawn record)
  CONFIGURATION_WEAKNESS_CHECK    weaknesses that are not CVEs (unsupported OS, legacy protocol, exposure, privilege, ...)
  FINDING_VERIFICATION            verdict + verification status per finding, coverage of what could be assessed

Certainty: a version match alone is POSSIBLY_AFFECTED. CONFIRMED_AFFECTED needs the advisory's prerequisites verified
on the host (e.g. the module compiled in) and the service listening. Nothing here exploits, triggers or connects to a
service; "verified" always means "the conditions are present", never "it was exploited".
"""
from __future__ import annotations

import hashlib
import logging
import re
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import delete, select

from app.models.incident import Incident
from app.models.vuln_intel import (
    HostInventory, HostWeakness, IntelRecord, InventoryPackage, PackageQueryCache, SoftwareComponent, VulnFinding,
)
from app.services.vuln_intel import connectors as c
from app.services.vuln_intel.correlation import Candidate, SourceGroup
from app.services.vuln_intel.http import IntelFetchError
from app.services.vuln_intel.versions import InvalidVersion, compare_upstream

logger = logging.getLogger("larp.vuln_intel.software")

# Curated product identity → NVD CPE vendor/product. A CPE query needs an identity established by a detector,
# never a name that looks alike.
CPE_IDENTITY = {"proftpd": ("proftpd", "proftpd"), "unrealircd": ("unrealircd", "unrealircd")}
SHA256 = re.compile(r"^[a-f0-9]{64}$")
PATH = re.compile(r"^/[\w./+@:~\-]{1,500}$")
TOKEN = re.compile(r"^[A-Za-z0-9._+:~\-]{1,128}$")
MAVEN_PART = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
MODULE = re.compile(r"\bmod_[a-z0-9_]{2,40}\b")
VERSION_TOKEN = r"\d+(?:\.\d+)+[a-z0-9]*"
WINDOW = re.compile(rf"(?:(?P<lo>{VERSION_TOKEN})\s+)?(?P<op>before|through|up to)\s+(?P<hi>{VERSION_TOKEN})", re.I)
MODIFIED_DISTRIBUTION = re.compile(r"(?i)trojan|backdoor|as distributed on certain mirror|malicious (?:code|modification)")
EXEC_SYMBOLS = {"system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve"}
LOOPBACK = ("127.", "::1")
DATABASE_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
                  11211: "Memcached"}
LEGACY_PORTS = {21: "FTP (mật khẩu truyền dạng rõ)", 23: "Telnet", 69: "TFTP", 512: "rexec", 513: "rlogin",
                514: "rsh", 6667: "IRC không mã hoá", 110: "POP3 không mã hoá", 143: "IMAP không mã hoá"}
RUNTIMES = ("java", "python", "ruby", "node", "perl", "php")
# End of standard support, from the distributions' published release cycles.
OS_SUPPORT_END = {"Ubuntu:14.04": date(2019, 4, 30), "Ubuntu:16.04": date(2021, 4, 30), "Ubuntu:18.04": date(2023, 5, 31),
                  "Ubuntu:20.04": date(2025, 5, 31), "Debian:8": date(2018, 6, 17), "Debian:9": date(2020, 7, 6),
                  "Debian:10": date(2022, 9, 10), "Debian:11": date(2024, 8, 14)}
INDICATOR_LEVELS = ("NONE", "SUSPICIOUS_SOURCE", "POTENTIALLY_BACKDOORED_BUILD", "VERIFIED_MODIFIED_BUILD",
                    "CONFIRMED_MALICIOUS_EXECUTION")
CACHE_ECOSYSTEM_CPE = "NVD-CPE"


def _cid(agent_id: str, *parts: Any) -> str:
    return hashlib.sha256("|".join([agent_id, *map(str, parts)]).encode()).hexdigest()[:32]


def _s(value: Any, limit: int = 200) -> Optional[str]:
    return value[:limit] if isinstance(value, str) and value else None


def _path(value: Any) -> Optional[str]:
    return value if isinstance(value, str) and PATH.match(value) else None


def _loc(item: Any) -> Optional[Dict[str, Any]]:
    """A file:line evidence item from the Agent (text kept as data, truncated)."""
    if not isinstance(item, dict) or not _path(item.get("path")):
        return None
    line = item.get("line")
    return {"path": item["path"], "line": line if isinstance(line, int) and 0 < line < 10_000_000 else None,
            "text": _s(item.get("text"), 200), **({"kind": _s(item.get("kind"), 32)} if item.get("kind") else {})}


# ── ingestion ─────────────────────────────────────────────────────────────────────────────────────────────────
def _ports(items: Any) -> List[Dict[str, Any]]:
    out = []
    for p in items if isinstance(items, list) else []:
        if isinstance(p, dict) and isinstance(p.get("port"), int) and 0 < p["port"] < 65536:
            out.append({"port": p["port"], "address": _s(p.get("address"), 64), "proto": "tcp"})
        elif isinstance(p, int) and 0 < p < 65536:
            out.append({"port": p, "address": None, "proto": "tcp"})
    return out[:40]


def _file(f: Any) -> Dict[str, Any]:
    f = f if isinstance(f, dict) else {}
    return {"sha256": f.get("sha256") if isinstance(f.get("sha256"), str) and SHA256.match(f["sha256"]) else None,
            "size": f.get("size") if isinstance(f.get("size"), int) else None,
            "mtime": f.get("mtime") if isinstance(f.get("mtime"), int) else None,
            "mode": _s(f.get("mode"), 8), "world_writable": bool(f.get("world_writable")),
            "dir_world_writable": bool(f.get("dir_world_writable"))}


def _indicators(si: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(si, dict):
        return None
    uses = []
    for u in (si.get("uses") or [])[:20]:
        loc = _loc(u)
        if loc:
            loc.update(guard=_s(u.get("guard"), 120), guard_defined=_loc(u.get("guard_defined")),
                       context=[_s(x, 200) for x in (u.get("context") or [])[:3] if _s(x, 200)])
            uses.append(loc)
    objects = []
    for o in (si.get("objects") or [])[:20]:
        if isinstance(o, dict) and _path(o.get("path")):
            objects.append({"path": o["path"], "imports": sorted({x for x in o.get("imports") or [] if x in EXEC_SYMBOLS}),
                            "mtime": o.get("mtime") if isinstance(o.get("mtime"), int) else None,
                            "sha256": o.get("sha256") if isinstance(o.get("sha256"), str) and SHA256.match(o["sha256"]) else None})
    return {"files_scanned": si.get("files_scanned") if isinstance(si.get("files_scanned"), int) else 0,
            "macros": [dict(_loc(m), name=_s(m.get("name"), 64)) for m in (si.get("macros") or [])[:20] if _loc(m)],
            "uses": uses, "objects": objects,
            "executable_imports": sorted({x for x in si.get("executable_imports") or [] if x in EXEC_SYMBOLS})}


def _build(b: Any) -> Dict[str, Any]:
    b = b if isinstance(b, dict) else {}
    names = lambda key: sorted({m for m in b.get(key) or [] if isinstance(m, str) and MODULE.fullmatch(m)})[:150]  # noqa: E731
    return {"options": [_s(o, 120) for o in (b.get("options") or [])[:30] if _s(o, 120)], "dso": bool(b.get("dso")),
            "static_modules": names("static_modules"), "shared_modules": names("shared_modules"),
            "module_banners": [_s(x, 64) for x in (b.get("module_banners") or [])[:160] if _s(x, 64)],
            "config_directives": [d for d in (_loc(x) for x in (b.get("config_directives") or [])[:40]) if d],
            "config_files": [p for p in (b.get("config_files") or [])[:10] if _path(p)]}


async def store(db, agent_id: str, software: Any, packages: List[Dict[str, Any]]) -> Dict[str, int]:
    """Replace the Agent's component inventory from the Agent's software facts (validated; text kept as data)."""
    await db.execute(delete(SoftwareComponent).where(SoftwareComponent.agent_id == agent_id)
                     .execution_options(synchronize_session=False))
    if not isinstance(software, dict):
        return {"services": 0, "unmanaged": 0, "jars": 0}
    versions = {p["name"]: p["version"] for p in packages}
    rows: Dict[str, SoftwareComponent] = {}
    service_of: Dict[Any, str] = {}
    for svc in (software.get("services") or [])[:200]:
        if not isinstance(svc, dict) or not _path(svc.get("exe")):
            continue
        package = svc.get("package") if isinstance(svc.get("package"), str) and TOKEN.match(svc["package"]) else None
        cid = _cid(agent_id, "service", svc["exe"])
        service_of[svc.get("pid")] = cid
        rows[cid] = SoftwareComponent(
            id=cid, agent_id=agent_id, kind="service", product=package or _s(svc.get("name"), 64),
            version=versions.get(package) if package else None, identity_source="dpkg" if package else None,
            managed=bool(package), package=package, exe_path=svc["exe"], sha256=_file(svc.get("file"))["sha256"],
            user=_s(svc.get("user"), 64), ports=_ports(svc.get("ports")),
            facts={"file": _file(svc.get("file")), "cmdline": _s(svc.get("cmdline"), 1500), "cwd": _path(svc.get("cwd"))})
    for comp in (software.get("components") or [])[:50]:
        if not isinstance(comp, dict) or not _path(comp.get("exe")):
            continue
        parent = service_of.get(comp.get("pid"))
        if comp.get("product") == "java-application":
            for jar in (comp.get("jars") or [])[:600]:
                if not isinstance(jar, dict) or not _path(jar.get("path")):
                    continue
                coords = [m for m in jar.get("maven") or [] if isinstance(m, dict) and all(
                    isinstance(m.get(k), str) and MAVEN_PART.match(m[k]) for k in ("groupId", "artifactId", "version"))]
                first = coords[0] if coords else None
                cid = _cid(agent_id, "jar", jar["path"], first["version"] if first else "")
                rows[cid] = SoftwareComponent(
                    id=cid, agent_id=agent_id, kind="jar", parent_id=parent,
                    product=f"{first['groupId']}:{first['artifactId']}" if first else None,
                    version=first["version"] if first else None,
                    identity_source="pom.properties" if first else None, managed=False, exe_path=jar["path"],
                    install_path=_path(comp.get("install_root")),
                    sha256=jar.get("sha256") if isinstance(jar.get("sha256"), str) and SHA256.match(jar["sha256"]) else None,
                    facts={"maven": [{**{k: m[k] for k in ("groupId", "artifactId", "version")}, "source": _s(m.get("source"), 200)}
                                     for m in coords[:4]],
                           "manifest": {k: _s(v, 128) for k, v in (jar.get("manifest") or {}).items()
                                        if isinstance(k, str) and isinstance(v, str)} if isinstance(jar.get("manifest"), dict) else {},
                           "loaded_by": _s(jar.get("loaded_by"), 16), "size": jar.get("size") if isinstance(jar.get("size"), int) else None})
            continue
        product = comp.get("product") if comp.get("product") in CPE_IDENTITY else None
        version = comp.get("version") if isinstance(comp.get("version"), str) and TOKEN.match(comp["version"]) else None
        evidence = [e for e in (_loc(x) for x in (comp.get("evidence") or [])[:12]) if e]
        cid = _cid(agent_id, "unmanaged", comp["exe"], version or "")
        rows[cid] = SoftwareComponent(
            id=cid, agent_id=agent_id, kind="unmanaged", parent_id=parent, product=product,
            vendor=CPE_IDENTITY[product][0] if product else None, version=version,
            identity_source="version_header" if product and version and any(e.get("kind") == "version_header" for e in evidence) else None,
            managed=False, exe_path=comp["exe"], install_path=_path(comp.get("install_root")),
            sha256=_file(comp.get("file"))["sha256"], ports=_ports(comp.get("ports")),
            user=rows[parent].user if parent in rows else None,
            facts={"evidence": evidence, "build": _build(comp.get("build")) if comp.get("build") else None,
                   "source_indicators": _indicators(comp.get("source_indicators")), "file": _file(comp.get("file"))})
    for row in rows.values():
        db.add(row)
    await db.flush()
    kinds = [r.kind for r in rows.values()]
    return {"services": kinds.count("service"), "unmanaged": kinds.count("unmanaged"), "jars": kinds.count("jar")}


def summary(software: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(software, dict):
        return None
    return {"schema": software.get("schema"), "duration_ms": software.get("duration_ms"),
            "budget_exhausted": bool(software.get("budget_exhausted")),
            "errors": [_s(e, 200) for e in (software.get("errors") or [])[:20] if _s(e, 200)]}


# ── evaluation (pure functions over stored facts) ──────────────────────────────────────────────────────────────
def indicator_level(si: Optional[Dict[str, Any]], exe_mtime: Optional[int]) -> Tuple[str, List[str]]:
    """How far the source/binary facts go, without ever running the code:
    SUSPICIOUS_SOURCE        a macro expands to a command-execution call
    POTENTIALLY_BACKDOORED_BUILD  it is used in a .c file under a guard that is defined (or unguarded): compiled in
    VERIFIED_MODIFIED_BUILD  the object compiled from that file imports the call, and the running executable, built
                             after it in the same tree, imports it too
    CONFIRMED_MALICIOUS_EXECUTION is never set from files: it needs observed behaviour (an incident)."""
    if not si or not si.get("macros"):
        return "NONE", []
    reasons = [f"Macro {m['name']} ({m['path']}:{m['line']}) gọi hàm thực thi lệnh: {m['text']}" for m in si["macros"][:3]]
    compiled = []
    for use in si.get("uses") or []:
        guard = use.get("guard") or ""
        if not guard:
            compiled.append(use)
        elif re.match(r"#\s*ifdef\b", guard) and use.get("guard_defined"):
            compiled.append(use)
        elif re.match(r"#\s*ifndef\b", guard) and not use.get("guard_defined"):
            compiled.append(use)
    if not compiled:
        return "SUSPICIOUS_SOURCE", reasons + ["Không thấy nơi dùng macro được biên dịch (guard chưa định nghĩa)."]
    for use in compiled[:3]:
        gd = use.get("guard_defined") or {}
        reasons.append(f"Dùng tại {use['path']}:{use['line']} `{use['text']}`"
                       + (f" dưới `{use['guard']}`, guard định nghĩa ở {gd.get('path')}:{gd.get('line')}" if use.get("guard") else ""))
    level = "POTENTIALLY_BACKDOORED_BUILD"
    used_files = {u["path"][:-2] + ".o" for u in compiled}
    objects = [o for o in si.get("objects") or [] if o["path"] in used_files and o.get("imports")]
    exe_imports = si.get("executable_imports") or []
    if objects and exe_imports and exe_mtime and all((o.get("mtime") or 0) <= exe_mtime for o in objects):
        level = "VERIFIED_MODIFIED_BUILD"
        reasons += [f"Object {o['path']} (sha256 {str(o.get('sha256'))[:16]}…) import {', '.join(o['imports'])}" for o in objects[:2]]
        reasons.append(f"Executable đang chạy import {', '.join(exe_imports)} và được build sau object trong cùng cây mã nguồn.")
    return level, reasons


AND_EARLIER = re.compile(rf"(?P<hi>{VERSION_TOKEN})\s+(?:and|or)\s+(?:earlier|below|prior)\b", re.I)


def _windows(description: str) -> List[Tuple[Optional[str], str, bool]]:
    """Affected windows stated in the advisory text: "A before B", "before B", "through B", "up to B", "B and earlier"."""
    out = [(m.group("lo"), m.group("hi"), m.group("op").lower() != "before") for m in WINDOW.finditer(description or "")]
    return out + [(None, m.group("hi"), True) for m in AND_EARLIER.finditer(description or "")]


def _cmp(a: Optional[str], b: Optional[str]) -> Optional[int]:
    if not isinstance(a, str) or not isinstance(b, str):
        return None
    try:
        return compare_upstream(a, b)
    except (InvalidVersion, ValueError, TypeError):
        return None


def cpe_range_match(version: str, cpes: List[Dict[str, Any]], vendor: str, product: str) -> Tuple[Optional[bool], Optional[Dict]]:
    """Local re-evaluation of NVD's configuration for this product (NVD's cpeName answer is a candidate list)."""
    relevant = [x for x in cpes or [] if x.get("vendor") == vendor and x.get("product") == product]
    if not relevant:
        return None, None
    for cpe in relevant:
        v = cpe.get("version")
        if v not in ("*", "-", None):
            r = _cmp(version, v.replace("\\", ""))
            if r == 0:
                return True, cpe
            continue
        bounds = {k: cpe[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding",
                                      "versionEndExcluding") if cpe.get(k)}
        if not bounds:
            continue
        ok = True
        for key, bound in bounds.items():
            r = _cmp(version, bound)
            if r is None:
                ok = False
            elif key == "versionStartIncluding":
                ok &= r >= 0
            elif key == "versionStartExcluding":
                ok &= r > 0
            elif key == "versionEndIncluding":
                ok &= r <= 0
            else:
                ok &= r < 0
        if ok:
            return True, cpe
    return False, relevant[0]


def module_state(module: str, build: Optional[Dict[str, Any]]) -> Tuple[str, str]:
    """PRESENT / ABSENT (enough evidence) / UNKNOWN for a module named by an advisory."""
    if not build:
        return "UNKNOWN", "Không có thông tin build/module của bản cài."
    if module in build.get("static_modules", []):
        return "PRESENT", (f"{module} được biên dịch tĩnh vào binary (chuỗi module trong binary"
                           + (f"; build option {', '.join(o for o in build.get('options', []) if module in o)}" if any(
                               module in o for o in build.get("options", [])) else "") + "): luôn được nạp, không cần LoadModule.")
    if module in build.get("shared_modules", []):
        loaded = [d for d in build.get("config_directives", []) if module in (d.get("text") or "")]
        if loaded:
            return "PRESENT", f"{module} là module động và được nạp ở {loaded[0]['path']}:{loaded[0]['line']}."
        return "UNKNOWN", f"{module} có dạng module động nhưng không thấy LoadModule trong cấu hình đã đọc."
    if any(module in o for o in build.get("options", [])):
        return "PRESENT", f"{module} có trong build option."
    if not build.get("dso") and build.get("static_modules"):
        return "ABSENT", (f"{module} không có trong build option, không có chuỗi module trong binary, DSO tắt và không có "
                          "file module động: không được biên dịch vào bản cài này.")
    return "UNKNOWN", f"Không đủ bằng chứng về {module} (DSO bật hoặc thiếu danh sách module)."


def evaluate_unmanaged(comp: SoftwareComponent, record: Dict[str, Any], indicator: Tuple[str, List[str]],
                       listening: bool) -> Dict[str, Any]:
    """Verdict for one NVD CVE on one identified unmanaged component."""
    vendor, product = CPE_IDENTITY[comp.product]
    version, desc = comp.version, record.get("description") or ""
    steps, preconditions = [], []
    in_range, cpe = cpe_range_match(version, record.get("cpes") or [], vendor, product)
    if in_range is False:
        return {"verdict": "REJECTED", "reason": "CPE_OUT_OF_RANGE",
                "detail": f"NVD trả CVE theo cpeName nhưng cấu hình CPE {cpe} không bao gồm {version} khi đánh giá lại."}
    steps.append({"step": "cpe_matching", "result": "IN_RANGE" if in_range else "NO_CPE_FOR_PRODUCT", "source": "NVD",
                  "record_id": record["cve_id"],
                  "detail": f"cpe:2.3:a:{vendor}:{product}:{version} khớp cấu hình NVD {cpe}." if in_range else
                  "NVD trả CVE theo cpeName nhưng không có cấu hình CPE chi tiết cho sản phẩm."})
    windows = _windows(desc)
    if windows:
        def includes(lo, hi, inclusive):
            if lo and (_cmp(version, lo) is None or _cmp(version, lo) < 0):
                return False
            r = _cmp(version, hi)
            return r is not None and (r < 0 or (inclusive and r == 0))
        if not any(includes(*w) for w in windows):
            return {"verdict": "REJECTED", "reason": "ADVISORY_RANGE_EXCLUDES",
                    "detail": f"Mô tả advisory giới hạn phiên bản ảnh hưởng {[' '.join(filter(None, w[:2])) for w in windows]}; "
                              f"{version} nằm ngoài, dù cấu hình CPE của NVD rộng hơn."}
    # The advisory names specific releases and none is the installed one (e.g. "ProFTPD 1.3.7 has ...", or
    # "1.3.5r3" for an installed 1.3.5) while NVD's range is wider: the version evidence conflicts.
    standalone = re.search(rf"(?<![\w.]){re.escape(version)}(?![\w.])", desc)
    mentioned = re.findall(rf"(?<![\w.]){VERSION_TOKEN}", desc)
    version_conflict = bool(mentioned and not standalone and not windows)
    build = (comp.facts or {}).get("build")
    for module in sorted(set(MODULE.findall(desc))):
        state, detail = module_state(module, build)
        preconditions.append({"type": "module", "name": module, "state": state, "detail": detail})
    if any(p["state"] == "ABSENT" for p in preconditions):
        absent = [p for p in preconditions if p["state"] == "ABSENT"]
        return {"verdict": "NOT_AFFECTED", "reason": "PRECONDITION_NOT_MET", "steps": steps, "preconditions": preconditions,
                "detail": "; ".join(p["detail"] for p in absent)}
    level, reasons = indicator
    if MODIFIED_DISTRIBUTION.search(desc):
        preconditions.append({"type": "modified_distribution", "name": "build provenance", "state": level,
                              "detail": "; ".join(reasons) or "Không có mã nguồn để kiểm tra bản phân phối."})
        if level in ("VERIFIED_MODIFIED_BUILD", "CONFIRMED_MALICIOUS_EXECUTION"):
            return {"verdict": "CONFIRMED_AFFECTED", "verification": "MODIFIED_BUILD_VERIFIED", "steps": steps,
                    "preconditions": preconditions}
        if level == "POTENTIALLY_BACKDOORED_BUILD":
            return {"verdict": "LIKELY_AFFECTED", "verification": "NEEDS_VERIFICATION", "steps": steps,
                    "preconditions": preconditions}
        return {"verdict": "POSSIBLY_AFFECTED", "verification": "NEEDS_VERIFICATION", "steps": steps,
                "preconditions": preconditions}
    if version_conflict:
        return {"verdict": "POSSIBLY_AFFECTED", "verification": "NEEDS_VERIFICATION", "steps": steps,
                "preconditions": preconditions + [{"type": "version", "name": version, "state": "UNKNOWN",
                                                   "detail": f"Advisory chỉ nêu phiên bản {', '.join(sorted(set(mentioned))[:4])}, "
                                                             f"không nêu {version}; khoảng CPE của NVD rộng hơn mô tả."}]}
    if preconditions and all(p["state"] == "PRESENT" for p in preconditions) and listening:
        return {"verdict": "CONFIRMED_AFFECTED", "verification": "PRECONDITIONS_VERIFIED", "steps": steps,
                "preconditions": preconditions}
    if any(p["state"] == "UNKNOWN" for p in preconditions):
        return {"verdict": "POSSIBLY_AFFECTED", "verification": "NEEDS_VERIFICATION", "steps": steps,
                "preconditions": preconditions}
    return {"verdict": "POSSIBLY_AFFECTED", "verification": "VERSION_MATCH", "steps": steps, "preconditions": preconditions}


def evaluate_maven(comp: SoftwareComponent, record: Dict[str, Any], loaded_by_listener: bool) -> Dict[str, Any]:
    if record.get("withdrawn"):
        return {"verdict": "REJECTED", "reason": "WITHDRAWN", "detail": "Advisory đã bị rút (withdrawn)."}
    entry = next((a for a in record.get("affected") or [] if a.get("ecosystem") == "Maven" and a.get("name") == comp.product), None)
    if entry is None:
        return {"verdict": "REJECTED", "reason": "NO_PACKAGE_ENTRY",
                "detail": f"Advisory không có mục Maven cho {comp.product}."}
    listed = comp.version in (entry.get("versions") or [])
    step = {"step": "affected_version_evaluation", "result": "AFFECTED", "source": "OSV", "record_id": record["id"],
            "detail": (f"OSV (Maven) liệt kê {comp.product} {comp.version} là phiên bản bị ảnh hưởng."
                       if listed else f"OSV đánh giá {comp.version} nằm trong khoảng ảnh hưởng {entry.get('ranges')}.")}
    verdict = "LIKELY_AFFECTED" if loaded_by_listener else "POSSIBLY_AFFECTED"
    return {"verdict": verdict, "verification": "OSV_VERSION_LISTED" if listed else "OSV_RANGE_MATCH", "steps": [step],
            "preconditions": [{"type": "usage", "name": "application code path", "state": "UNKNOWN",
                               "detail": "Thư viện được nạp bởi dịch vụ đang chạy; chưa xác minh ứng dụng có dùng chức "
                                         "năng bị ảnh hưởng." if loaded_by_listener else "Không thấy dịch vụ đang chạy nạp thư viện này."}]}


# ── assessment of one Agent ───────────────────────────────────────────────────────────────────────────────────
class _Stages:
    """Emits real trace stages when a recorder is given (each after committing the work it describes)."""

    def __init__(self, db, rec):
        self.db, self.rec = db, rec

    async def start(self, stage, summary, source="ENDPOINT_AGENT"):
        if self.rec:
            await self.db.commit()
            await self.rec.start_stage(stage, summary=summary, source_type=source)

    async def done(self, stage, summary, *, source="ENDPOINT_AGENT", evidence=(), result=None, partial=False):
        if self.rec:
            await self.db.commit()
            await self.rec.complete_stage(stage, summary=summary, source_type=source, evidence_refs=list(evidence)[:20],
                                          safe_result=result, status="PARTIAL" if partial else "COMPLETED")


async def _nvd_by_cpe(db, client, name, allow_online, errors) -> Tuple[Optional[List[Dict[str, Any]]], str]:
    key = hashlib.sha256(f"{CACHE_ECOSYSTEM_CPE}|{name}|".encode()).hexdigest()
    cached = await db.get(PackageQueryCache, key)
    if allow_online:
        try:
            records = await c.search_cves_by_cpe(client, name)
            for rec in records:
                from app.services.vuln_intel.monitor import _store_record
                await _store_record(db, "NVD", rec["cve_id"], rec, [rec["cve_id"]], rec["published"], rec["modified"])
            ids = [r["cve_id"] for r in records]
            if cached is None:
                db.add(PackageQueryCache(key=key, ecosystem=CACHE_ECOSYSTEM_CPE, name=name, version="", record_ids=ids))
            else:
                cached.record_ids = ids
            await db.flush()
            return records, "ONLINE"
        except (IntelFetchError, ValueError) as exc:
            errors.append(f"NVD {name}: {getattr(exc, 'kind', type(exc).__name__)}")
    if cached is None:
        return None, "NO_INTEL"
    rows = [await db.get(IntelRecord, f"NVD:{i}") for i in cached.record_ids or []]
    return [r.data for r in rows if r is not None], "CACHE"


async def _osv_maven(db, client, comps, allow_online, errors) -> Dict[str, Tuple[Optional[List[Dict[str, Any]]], str]]:
    from app.services.vuln_intel.monitor import _aware, _query_key, _store_record
    queries = sorted({("Maven", x.product, x.version) for x in comps})
    out: Dict[Tuple[str, str, str], Tuple[Optional[List[str]], str]] = {}
    if allow_online and queries:
        try:
            answers = await c.query_package_vulnerabilities(client, queries)
            # One advisory often covers several JARs (e.g. a GHSA for two artifacts of one project). Store it once:
            # a second db.add of the same pending record_id fails the flush with a primary-key violation.
            stored = set()
            for q, vulns in answers.items():
                key = _query_key(*q)
                row = await db.get(PackageQueryCache, key)
                ids = [v["id"] for v in vulns]
                if row is None:
                    db.add(PackageQueryCache(key=key, ecosystem=q[0], name=q[1], version=q[2], record_ids=ids))
                else:
                    row.record_ids = ids
                out[q] = (ids, "ONLINE")
                for v in vulns:
                    if v["id"] in stored:
                        continue
                    stored.add(v["id"])
                    cached = await db.get(IntelRecord, f"OSV:{v['id']}")
                    if cached is not None and v.get("modified") and _aware(cached.modified_at) == c._time(v["modified"]):
                        continue  # unchanged since it was cached
                    try:
                        parsed = c.parse_osv(await c.get_osv_record(client, v["id"]), ["Maven"])
                        await _store_record(db, "OSV", v["id"], parsed, parsed["cve_ids"], parsed["published"], parsed["modified"])
                    except (IntelFetchError, ValueError) as exc:
                        errors.append(f"OSV {v['id']}: {getattr(exc, 'kind', type(exc).__name__)}")
            await db.flush()
        except (IntelFetchError, ValueError) as exc:
            errors.append(f"OSV Maven: {getattr(exc, 'kind', type(exc).__name__)}")
    result = {}
    for q in queries:
        ids, mode = out.get(q, (None, None))
        if ids is None:
            row = await db.get(PackageQueryCache, _query_key(*q))
            ids, mode = (list(row.record_ids or []), "CACHE") if row is not None else (None, "NO_INTEL")
        records = None
        if ids is not None:
            records = [r.data for r in [await db.get(IntelRecord, f"OSV:{i}") for i in ids] if r is not None]
        result[f"{q[1]}@{q[2]}"] = (records, mode)
    return result


def _candidate(agent_id, comp, vuln_id, verdict, record_src, nvd, kev, sources, summary, published, modified, ctype):
    exposure_ports = sorted({p["port"] for p in comp.ports or []})
    group = SourceGroup(comp.product, comp.version, [{"name": (comp.exe_path or "").rsplit("/", 1)[-1] or comp.product,
                                                      "listening": bool(exposure_ports), "running": bool(exposure_ports),
                                                      "listen_ports": exposure_ports}],
                        f"pkg:{'maven/' + comp.product.replace(':', '/') if ctype == 'maven' else 'generic/' + comp.product}@{comp.version}")
    evidence = [{"step": "inventory", "result": "OBSERVED", "source": "ENDPOINT_AGENT",
                 "detail": f"{comp.product} {comp.version} tại {comp.exe_path} (sha256 {comp.sha256 or '?'}); "
                           f"định danh từ {comp.identity_source}; không thuộc dpkg."},
                *verdict.get("steps", [])]
    for p in verdict.get("preconditions") or []:
        evidence.append({"step": "configuration_verification", "result": p["state"], "source": "ENDPOINT_AGENT",
                         "detail": f"{p['type']} {p['name']}: {p['detail']}"})
    evidence.append({"step": "exposure_verification", "result": "LISTENING" if exposure_ports else "INSTALLED_ONLY",
                     "source": "ENDPOINT_AGENT",
                     "detail": f"Dịch vụ lắng nghe cổng {exposure_ports}." if exposure_ports else "Không thấy cổng lắng nghe."})
    cand = Candidate(agent_id, vuln_id, group, verdict["verdict"], f"{ctype}_{record_src}", None,
                     "UNKNOWN", None, evidence, sources, nvd, kev, summary, published, modified,
                     component_type=ctype, component_id=comp.id, install_path=comp.install_path or comp.exe_path,
                     verification=verdict.get("verification"), cwe=(nvd or {}).get("cwe"),
                     preconditions=verdict.get("preconditions"))
    if kev:
        cand.evidence.append({"step": "kev_enrichment", "result": "IN_KEV", "source": "CISA_KEV", "record_id": vuln_id,
                              "detail": f"CISA KEV thêm ngày {kev.get('date_added')}: đã bị khai thác ngoài thực tế ở đâu đó; "
                                        "không có nghĩa là máy này đã bị khai thác."})
        cand.sources.append({"source": "CISA_KEV", "id": vuln_id, "date_added": kev.get("date_added"),
                             "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})
    return cand


async def assess(db, client, inv: HostInventory, kev: Dict[str, Dict[str, Any]], run_id: Optional[str], *,
                 allow_online: bool, rec=None) -> Dict[str, Any]:
    """Assess the Agent's software beyond dpkg. Writes findings (scope "software"), weaknesses and component status.
    Returns counters and the coverage table."""
    from app.services.vuln_intel.monitor import upsert_findings
    agent_id = inv.agent_id
    st = _Stages(db, rec)
    errors: List[str] = []
    comps = (await db.scalars(select(SoftwareComponent).where(SoftwareComponent.agent_id == agent_id))).all()
    services = [x for x in comps if x.kind == "service"]
    unmanaged = [x for x in comps if x.kind == "unmanaged"]
    jars = [x for x in comps if x.kind == "jar"]

    await st.start("SERVICE_EXECUTABLE_MAPPING", "Đang liên kết dịch vụ đang lắng nghe với executable.")
    with_exe = [s for s in services if s.exe_path]
    await st.done("SERVICE_EXECUTABLE_MAPPING",
                  f"{len(services)} dịch vụ lắng nghe; {len(with_exe)} đã liên kết tới executable (kèm SHA-256)." if services else
                  "Inventory không có dữ liệu dịch vụ (Agent cũ chưa gửi phần software).",
                  evidence=[s.id for s in services], result={"services": len(services)}, partial=not services)

    await st.start("PACKAGE_OWNERSHIP", "Đang xác định package dpkg sở hữu executable.")
    managed = [s for s in services if s.managed]
    await st.done("PACKAGE_OWNERSHIP", f"{len(managed)} dịch vụ thuộc dpkg; {len(services) - len(managed)} không thuộc package nào.",
                  evidence=[s.id for s in services if not s.managed], result={"managed": len(managed),
                                                                             "unmanaged": len(services) - len(managed)})

    await st.start("UNMANAGED_SOFTWARE_IDENTIFICATION", "Đang nhận diện phần mềm cài ngoài trình quản lý gói.")
    identified = [x for x in unmanaged if x.product and x.version]
    coords = [x for x in jars if x.product and x.version]
    await st.done("UNMANAGED_SOFTWARE_IDENTIFICATION",
                  f"{len(identified)}/{len(unmanaged)} phần mềm ngoài dpkg nhận diện được sản phẩm/phiên bản "
                  f"({', '.join(f'{x.product} {x.version}' for x in identified) or 'không có'}); "
                  f"{len(coords)}/{len(jars)} JAR có Maven coordinates.",
                  evidence=[x.id for x in identified], result={"unmanaged": len(unmanaged), "identified": len(identified),
                                                              "jars": len(jars), "jars_with_coordinates": len(coords)})

    await st.start("PRODUCT_VERSION_VERIFICATION", "Đang kiểm tra bằng chứng của từng định danh.")
    verified = [x for x in identified if x.identity_source and (x.facts or {}).get("evidence")]
    rejected_identity = [x for x in identified if x not in verified]
    detail = [f"{x.product} {x.version}: {e['path']}:{e['line']}" for x in verified for e in (x.facts or {}).get("evidence", [])
              if e.get("kind") == "version_header"][:6]
    await st.done("PRODUCT_VERSION_VERIFICATION",
                  "Định danh có bằng chứng file: " + ("; ".join(detail) or "không có") +
                  (f". Bỏ {len(rejected_identity)} định danh thiếu bằng chứng." if rejected_identity else ".") +
                  f" JAR: chỉ dùng pom.properties, không đoán từ tên file.",
                  evidence=[x.id for x in verified], result={"verified": len(verified)})

    await st.start("SOFTWARE_CVE_LOOKUP", "Đang tra cứu CVE (NVD theo CPE, OSV theo Maven coordinates).", source="VULN_INTEL")
    lookups: Dict[str, Tuple[Optional[List[Dict[str, Any]]], str]] = {}
    for comp in verified:
        vendor, product = CPE_IDENTITY[comp.product]
        lookups[comp.id] = await _nvd_by_cpe(db, client, c.cpe_name(vendor, product, comp.version), allow_online, errors)
    maven = await _osv_maven(db, client, coords, allow_online, errors)
    modes = [m for _, m in lookups.values()] + [m for _, m in maven.values()]
    await st.done("SOFTWARE_CVE_LOOKUP",
                  f"NVD: {sum(len(r or []) for r, _ in lookups.values())} CVE ứng viên cho {len(lookups)} sản phẩm; "
                  f"OSV Maven: {sum(1 for r, _ in maven.values() if r)} artifact có advisory / {len(maven)} truy vấn; "
                  f"nguồn: {', '.join(sorted(set(modes))) or 'không truy vấn'}" + (f"; lỗi: {'; '.join(errors[:3])}" if errors else "."),
                  source="VULN_INTEL", result={"modes": sorted(set(modes)), "errors": errors[:5]},
                  partial=bool(errors) or "NO_INTEL" in modes)

    await st.start("AFFECTED_CONDITION_CHECK", "Đang kiểm tra khoảng phiên bản và điều kiện ảnh hưởng.", source="DETERMINISTIC")
    incidents = (await db.scalars(select(Incident).where(Incident.agent_id == agent_id))).all()
    candidates: List[Candidate] = []
    rejected: List[Dict[str, Any]] = []
    indicator_of: Dict[str, Tuple[str, List[str]]] = {}
    for comp in unmanaged:
        level, reasons = indicator_level((comp.facts or {}).get("source_indicators"), ((comp.facts or {}).get("file") or {}).get("mtime"))
        if level != "NONE" and comp.exe_path and any(comp.exe_path in f"{i.title} {i.description} {i.detection_evidence}"
                                                     for i in incidents):
            reasons.append("Có incident trên Agent nhắc tới executable này: cần phân tích viên liên kết hành vi.")
        indicator_of[comp.id] = (level, reasons)
    for comp in verified:
        records, mode = lookups[comp.id]
        for record in records or []:
            verdict = evaluate_unmanaged(comp, record, indicator_of.get(comp.id, ("NONE", [])), bool(comp.ports))
            if verdict["verdict"] == "REJECTED":
                rejected.append({"component": comp.id, "vuln": record["cve_id"], **verdict})
                continue
            cvss_src = [{"source": "NVD", "id": record["cve_id"], "modified": record.get("modified"),
                         "url": f"https://nvd.nist.gov/vuln/detail/{record['cve_id']}"}]
            cand = _candidate(agent_id, comp, record["cve_id"], verdict, "nvd_cpe", record, kev.get(record["cve_id"]),
                              cvss_src, record.get("description"), record.get("published"), record.get("modified"), "unmanaged")
            cand.evidence.insert(1, {"step": "identity_normalization", "result": c.cpe_name(*CPE_IDENTITY[comp.product], comp.version),
                                     "source": "DETERMINISTIC", "detail": "CPE từ bảng định danh sản phẩm + phiên bản đọc từ file."})
            if verdict["verdict"] == "NOT_AFFECTED":
                rejected.append({"component": comp.id, "vuln": record["cve_id"], "verdict": "NOT_AFFECTED",
                                 "reason": verdict.get("reason"), "detail": verdict.get("detail")})
                cand.verification = "PRECONDITION_NOT_MET"
            candidates.append(cand)
    listeners = {x.id for x in services if any(not (p.get("address") or "").startswith(LOOPBACK) for p in x.ports or [])}
    for comp in coords:
        records, mode = maven.get(f"{comp.product}@{comp.version}", (None, "NO_INTEL"))
        by_vuln: Dict[str, Dict[str, Any]] = {}
        for record in records or []:
            vuln = next((a for a in record.get("cve_ids") or [] if a.startswith("CVE-")), record["id"])
            by_vuln.setdefault(vuln, record)
        for vuln, record in by_vuln.items():
            verdict = evaluate_maven(comp, record, comp.parent_id in listeners)
            if verdict["verdict"] == "REJECTED":
                rejected.append({"component": comp.id, "vuln": vuln, **verdict})
                continue
            sev = next((s.get("score") for s in record.get("severity") or []), None)
            src = [{"source": "OSV", "id": record["id"], "modified": record.get("modified"),
                    "url": f"https://osv.dev/vulnerability/{record['id']}"}]
            nvd_cached = await db.get(IntelRecord, f"NVD:{vuln}") if vuln.startswith("CVE-") else None
            cand = _candidate(agent_id, comp, vuln, verdict, "osv", nvd_cached.data if nvd_cached else None,
                              kev.get(vuln), src, record.get("summary") or record.get("details"), record.get("published"),
                              record.get("modified"), "maven")
            if sev and not nvd_cached:
                cand.evidence.append({"step": "cve_enrichment", "result": "CVSS vector (OSV)", "source": "OSV",
                                      "record_id": record["id"], "detail": f"Vector từ advisory: {sev}."})
            candidates.append(cand)
    await st.done("AFFECTED_CONDITION_CHECK",
                  f"{len(candidates)} cặp phần mềm/CVE qua kiểm tra phiên bản; điều kiện tiên quyết: "
                  + ", ".join(f"{p['name']}={p['state']}" for cand in candidates for p in (cand.preconditions or [])
                              if p["type"] in ("module", "modified_distribution"))[:600] + ".",
                  source="DETERMINISTIC", evidence=[x.component_id for x in candidates],
                  result={"candidates": len(candidates)})

    await st.start("FALSE_POSITIVE_CHECK", "Đang loại các khớp sai.", source="DETERMINISTIC")
    reasons: Dict[str, int] = {}
    for r in rejected:
        reasons[r.get("reason") or "OTHER"] = reasons.get(r.get("reason") or "OTHER", 0) + 1
    await st.done("FALSE_POSITIVE_CHECK",
                  f"Loại/không ảnh hưởng {len(rejected)}: " + (", ".join(f"{k} {v}" for k, v in sorted(reasons.items())) or "không có")
                  + ". " + "; ".join(f"{r['vuln']}: {r['detail']}" for r in rejected[:3])[:700],
                  source="DETERMINISTIC", result={"rejected": len(rejected), "reasons": reasons})

    await st.start("CONFIGURATION_WEAKNESS_CHECK", "Đang kiểm tra cấu hình và các điểm yếu không phải CVE.", source="DETERMINISTIC")
    # Advisory references for a suspicious build: the CVEs about a modified distribution of that same product.
    dist_refs = {comp.id: [{"id": r["cve_id"], "url": f"https://nvd.nist.gov/vuln/detail/{r['cve_id']}"}
                           for r in (lookups.get(comp.id, (None, ""))[0] or []) if MODIFIED_DISTRIBUTION.search(r.get("description") or "")]
                 for comp in verified}
    weaknesses = weaknesses_for(inv, services, unmanaged, indicator_of, dist_refs)
    wcounts = await upsert_weaknesses(db, agent_id, weaknesses)
    await st.done("CONFIGURATION_WEAKNESS_CHECK",
                  f"{len(weaknesses)} điểm yếu: " + ", ".join(sorted({w['kind'] for w in weaknesses})) + "." if weaknesses else
                  "Không có điểm yếu cấu hình nào theo các quy tắc hiện có.",
                  source="DETERMINISTIC", result=wcounts)

    await st.start("FINDING_VERIFICATION", "Đang kiểm chứng và lưu findings của phần mềm ngoài dpkg.", source="DETERMINISTIC")
    keep = [cand for cand in candidates if cand.classification]
    versions: Dict[str, set] = {x.id: {x.version} for x in comps if x.version}
    counts = await upsert_findings(db, agent_id, keep, run_id, versions, scope="software")
    coverage = coverage_for(inv, services, unmanaged, jars, lookups, maven)
    by_comp: Dict[str, Dict[str, int]] = {}
    for cand in keep:
        entry = by_comp.setdefault(cand.component_id, {})
        entry[cand.classification] = entry.get(cand.classification, 0) + 1
    for comp in comps:
        status = component_status(comp, lookups, maven)
        comp.assessment = {"status": status, "findings": by_comp.get(comp.id, {}),
                           "indicator": indicator_of.get(comp.id, ("NONE", []))[0] if comp.kind == "unmanaged" else None}
    await db.flush()
    classes: Dict[str, int] = {}
    for cand in keep:
        classes[cand.classification] = classes.get(cand.classification, 0) + 1
    await st.done("FINDING_VERIFICATION",
                  f"Findings phần mềm ngoài dpkg: {classes or 'không có'}; mức xác minh: "
                  + ", ".join(sorted({f'{x.verification}' for x in keep if x.verification})) + ". "
                  f"Độ phủ: {coverage['assessed']}/{coverage['total']} thành phần đã đánh giá.",
                  source="DETERMINISTIC", evidence=[x.component_id for x in keep],
                  result={"classes": classes, "coverage": {k: coverage[k] for k in ("assessed", "total")}},
                  partial=coverage["assessed"] < coverage["total"])
    return {"counts": counts, "classes": classes, "rejected": len(rejected), "weaknesses": len(weaknesses),
            "coverage": coverage, "errors": errors[:10],
            "complete": not errors and all(m != "NO_INTEL" for m in modes)}


def component_status(comp: SoftwareComponent, lookups, maven) -> str:
    if comp.kind == "service":
        return "ASSESSED_VIA_PACKAGE" if comp.managed else "UNMANAGED"
    if comp.kind == "unmanaged":
        if not (comp.product and comp.version):
            return "UNASSESSED_UNIDENTIFIED"
        if not comp.identity_source:
            return "UNASSESSED_NO_EVIDENCE"
        mode = lookups.get(comp.id, (None, "NO_INTEL"))[1]
        return {"ONLINE": "ASSESSED", "CACHE": "ASSESSED_FROM_CACHE"}.get(mode, "UNASSESSED_NO_INTEL")
    if not (comp.product and comp.version):
        return "UNASSESSED_NO_COORDINATES"
    mode = maven.get(f"{comp.product}@{comp.version}", (None, "NO_INTEL"))[1]
    return {"ONLINE": "ASSESSED", "CACHE": "ASSESSED_FROM_CACHE"}.get(mode, "UNASSESSED_NO_INTEL")


def coverage_for(inv, services, unmanaged, jars, lookups, maven) -> Dict[str, Any]:
    statuses = [component_status(x, lookups, maven) for x in [*unmanaged, *jars]]
    assessed = sum(s.startswith("ASSESSED") for s in statuses)
    return {"dpkg_packages": inv.package_count, "services": len(services),
            "services_managed": sum(1 for s in services if s.managed),
            "services_unmanaged": sum(1 for s in services if not s.managed),
            "unmanaged": len(unmanaged), "unmanaged_identified": sum(1 for x in unmanaged if x.product and x.version),
            "jars": len(jars), "jars_with_coordinates": sum(1 for x in jars if x.product),
            "total": len(statuses), "assessed": assessed,
            "unassessed": [{"path": x.exe_path, "status": s} for x, s in zip([*unmanaged, *jars], statuses)
                           if not s.startswith("ASSESSED")][:80]}


# ── weaknesses (not CVEs) ─────────────────────────────────────────────────────────────────────────────────────
def weaknesses_for(inv, services, unmanaged, indicator_of, dist_refs=None) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    key = (inv.ecosystem or "").replace(":LTS", "")
    end = OS_SUPPORT_END.get(key)
    if end and date.today() > end:
        out.append({"kind": "UNSUPPORTED_OS", "subject": key, "severity": "HIGH", "status": "OBSERVED",
                    "title": f"Hệ điều hành {inv.os_id} {inv.os_version} đã hết hỗ trợ chuẩn",
                    "detail": f"{key} hết hỗ trợ chuẩn từ {end.isoformat()}; bản vá bảo mật chỉ còn qua chương trình trả phí "
                              "(Ubuntu Pro/ESM, Debian LTS/ELTS) nếu có.",
                    "evidence": [{"source": "ENDPOINT_AGENT", "detail": f"os-release: {inv.os_id} {inv.os_version}; kernel {inv.kernel_release}"}],
                    "remediation": "Nâng cấp lên bản phát hành còn được hỗ trợ hoặc đăng ký hỗ trợ mở rộng.",
                    "references": [{"url": "https://ubuntu.com/about/release-cycle" if key.startswith("Ubuntu")
                                    else "https://wiki.debian.org/LTS"}]})
    for svc in services:
        public = [p for p in svc.ports or [] if not (p.get("address") or "").startswith(LOOPBACK)]
        for p in public:
            if p["port"] in LEGACY_PORTS:
                out.append({"kind": "LEGACY_PROTOCOL", "subject": f"{svc.exe_path}:{p['port']}", "severity": "MEDIUM",
                            "status": "OBSERVED", "component_id": svc.id,
                            "title": f"Giao thức cũ/không mã hoá trên cổng {p['port']}: {LEGACY_PORTS[p['port']]}",
                            "detail": f"{svc.exe_path} lắng nghe {p.get('address') or '*'}:{p['port']}.",
                            "evidence": [{"source": "ENDPOINT_AGENT", "component_id": svc.id, "detail": f"socket LISTEN {p.get('address')}:{p['port']}"}],
                            "remediation": "Tắt dịch vụ nếu không cần, hoặc thay bằng giao thức có mã hoá (SFTP/FTPS, IRC qua TLS)."})
            if p["port"] in DATABASE_PORTS and (p.get("address") in ("0.0.0.0", "::", None)):
                out.append({"kind": "EXPOSED_SERVICE", "subject": f"{svc.exe_path}:{p['port']}", "severity": "MEDIUM",
                            "status": "OBSERVED", "component_id": svc.id,
                            "title": f"{DATABASE_PORTS[p['port']]} lắng nghe trên mọi giao diện mạng",
                            "detail": f"{svc.exe_path} bind {p.get('address') or '*'}:{p['port']}.",
                            "evidence": [{"source": "ENDPOINT_AGENT", "component_id": svc.id, "detail": f"socket LISTEN {p.get('address')}:{p['port']}"}],
                            "remediation": "Chỉ bind vào địa chỉ nội bộ cần thiết và giới hạn bằng firewall (do quản trị viên quyết định)."})
        exe = (svc.exe_path or "").rsplit("/", 1)[-1]
        runtime = any(exe.startswith(r) for r in RUNTIMES)
        if svc.user == "root" and public and (not svc.managed or runtime):
            out.append({"kind": "EXCESSIVE_PRIVILEGE", "subject": svc.exe_path, "severity": "MEDIUM", "status": "OBSERVED",
                        "component_id": svc.id,
                        "title": f"Dịch vụ {'runtime ' if runtime else 'ngoài dpkg '}chạy bằng root và mở cổng mạng",
                        "detail": f"{svc.exe_path} (user root) lắng nghe {[p['port'] for p in public]}.",
                        "evidence": [{"source": "ENDPOINT_AGENT", "component_id": svc.id, "detail": f"process user root; ports {[p['port'] for p in public]}"}],
                        "remediation": "Chạy dịch vụ bằng tài khoản riêng ít quyền; kiểm tra cơ chế hạ quyền của ứng dụng."})
        file = (svc.facts or {}).get("file") or {}
        if file.get("world_writable") or file.get("dir_world_writable"):
            out.append({"kind": "WRITABLE_EXECUTABLE", "subject": svc.exe_path, "severity": "HIGH", "status": "OBSERVED",
                        "component_id": svc.id, "title": "Executable của dịch vụ có thể bị ghi bởi mọi người dùng",
                        "detail": f"{svc.exe_path}: mode {file.get('mode')}, thư mục world-writable={file.get('dir_world_writable')}.",
                        "evidence": [{"source": "ENDPOINT_AGENT", "component_id": svc.id, "detail": f"mode {file.get('mode')}"}],
                        "remediation": "Bỏ quyền ghi cho other trên executable và thư mục chứa nó."})
    for comp in unmanaged:
        level, reasons = indicator_of.get(comp.id, ("NONE", []))
        if level == "NONE":
            continue
        out.append({"kind": "SUSPICIOUS_CODE", "subject": comp.exe_path, "component_id": comp.id,
                    "severity": "CRITICAL" if level == "VERIFIED_MODIFIED_BUILD" else "HIGH", "status": level,
                    "title": f"Mã nguồn/binary đáng ngờ trong {comp.product or comp.exe_path}"
                             f"{' ' + comp.version if comp.version else ''}: {level}",
                    "detail": " ".join(reasons)[:3000] + " Không có bằng chứng hành vi cho thấy đoạn mã đã được kích hoạt.",
                    "evidence": [{"source": "ENDPOINT_AGENT", "component_id": comp.id, "detail": r} for r in reasons[:8]]
                                + [{"source": "ENDPOINT_AGENT", "component_id": comp.id,
                                    "detail": f"executable {comp.exe_path} sha256 {comp.sha256}"}],
                    "remediation": "Cô lập dịch vụ theo quy trình đã phê duyệt, thay bằng bản build từ nguồn chính thức đã kiểm "
                                   "chữ ký; không kích hoạt thử đoạn mã.",
                    "references": (dist_refs or {}).get(comp.id, [])})
    return out


async def upsert_weaknesses(db, agent_id: str, items: List[Dict[str, Any]]) -> Dict[str, int]:
    from app.services.vuln_intel.monitor import utcnow
    now = utcnow()
    existing = {w.dedup_key: w for w in (await db.scalars(select(HostWeakness).where(HostWeakness.agent_id == agent_id))).all()}
    seen, new = set(), 0
    for item in items:
        key = hashlib.sha256(f"{agent_id}|{item['kind']}|{item['subject']}".encode()).hexdigest()
        seen.add(key)
        row = existing.get(key)
        values = dict(kind=item["kind"], title=item["title"][:256], severity=item["severity"], status=item["status"],
                      component_id=item.get("component_id"), detail=item.get("detail"), evidence=item.get("evidence") or [],
                      references=item.get("references") or [], remediation=(item.get("remediation") or "")[:512] or None,
                      last_seen_at=now, resolved_at=None)
        if row is None:
            db.add(HostWeakness(dedup_key=key, agent_id=agent_id, first_seen_at=now, **values))
            new += 1
        else:
            for k, v in values.items():
                setattr(row, k, v)
    resolved = 0
    for key, row in existing.items():
        if key not in seen and row.resolved_at is None:
            row.resolved_at = now
            resolved += 1
    await db.flush()
    return {"weaknesses": len(items), "new": new, "resolved": resolved}


async def coverage_table(db, agent_id: str) -> List[Dict[str, Any]]:
    """Service | Port | Executable | Package | Version | CVE status | Findings | Evidence, plus unmanaged/JAR rows."""
    comps = (await db.scalars(select(SoftwareComponent).where(SoftwareComponent.agent_id == agent_id))).all()
    findings = (await db.scalars(select(VulnFinding).where(VulnFinding.agent_id == agent_id,
                                                         VulnFinding.resolved_at.is_(None)))).all()
    by_component: Dict[str, Dict[str, int]] = {}
    for f in findings:
        if f.component_id:
            entry = by_component.setdefault(f.component_id, {})
            entry[f.classification] = entry.get(f.classification, 0) + 1
    src = {}
    pkgs = (await db.scalars(select(InventoryPackage).where(InventoryPackage.agent_id == agent_id))).all()
    for p in pkgs:
        src[p.name] = p.source_name
    by_source: Dict[str, Dict[str, int]] = {}
    for f in findings:
        if not f.component_id:
            entry = by_source.setdefault(f.source_package, {})
            entry[f.classification] = entry.get(f.classification, 0) + 1
    unmanaged_by_parent = {x.parent_id: x for x in comps if x.kind == "unmanaged"}
    rows = []
    for comp in sorted(comps, key=lambda x: ({"service": 0, "unmanaged": 1, "jar": 2}[x.kind], min([p["port"] for p in x.ports or []] or [99999]), x.exe_path or "")):
        if comp.kind == "service":
            target = unmanaged_by_parent.get(comp.id)
            counts = by_source.get(src.get(comp.package or "", ""), {}) if comp.managed else (
                by_component.get(target.id, {}) if target else {})
            status = (comp.assessment or {}).get("status") or ("ASSESSED_VIA_PACKAGE" if comp.managed else "UNMANAGED")
            if target is not None:
                status = (target.assessment or {}).get("status") or status
            rows.append({"kind": "service", "component_id": comp.id, "service": comp.product,
                         "ports": comp.ports or [], "executable": comp.exe_path, "package": comp.package,
                         "managed": comp.managed, "product": (target.product if target else comp.product),
                         "version": target.version if target else comp.version, "status": status,
                         "findings": counts, "sha256": comp.sha256, "user": comp.user,
                         "evidence_ids": [comp.id] + ([target.id] if target else []),
                         "indicator": (target.assessment or {}).get("indicator") if target else None})
        elif comp.kind == "jar":
            rows.append({"kind": "jar", "component_id": comp.id, "service": None, "ports": [], "executable": comp.exe_path,
                         "package": None, "managed": False, "product": comp.product, "version": comp.version,
                         "status": (comp.assessment or {}).get("status") or ("UNASSESSED_NO_COORDINATES" if not comp.product else None),
                         "findings": by_component.get(comp.id, {}), "sha256": comp.sha256, "user": None,
                         "evidence_ids": [comp.id], "parent_id": comp.parent_id, "indicator": None})
    return rows
