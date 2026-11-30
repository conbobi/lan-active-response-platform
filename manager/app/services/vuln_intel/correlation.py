"""Correlation: host inventory → evidence-backed findings. Pure functions over already validated data.

Pipeline per (Agent, source package, CVE):
  1. package identity normalization   binary packages grouped by Debian *source* package + source version
                                      (the security tracker and DSA/DLA are keyed by source package)
  2. PURL / CPE matching              pkg:deb/debian/<src>@<ver>?distro=<codename>; CPE only through the curated
                                      CPE_PRODUCTS table, never by comparing names to CVE text
  3. affected version evaluation      OSV ECOSYSTEM ranges re-evaluated here with dpkg ordering
  4. distribution backport check      a distro fixed version <= installed wins over an upstream CPE range
  5. configuration/exposure           does a running process execute a file of the package; does it listen
  6. CVE/KEV enrichment               CVSS from NVD, CISA KEV membership (priority only, never "exploited here")
  7. finding                          verdict + every step recorded as evidence

Verdicts:
  CONFIRMED_AFFECTED  distro tracker says this release's version is affected AND the component runs on the host
  LIKELY_AFFECTED     distro tracker says affected, component not observed running
  POSSIBLY_AFFECTED   only the upstream CPE range matches; the distro has no statement for this release yet
  NOT_AFFECTED        the distro fixed version is <= installed (backport), or the upstream range excludes it
  UNKNOWN             version or range unparseable, ecosystem unsupported
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.services.vuln_intel.versions import (
    InvalidVersion, compare_deb, compare_upstream, deb_upstream, in_ecosystem_range, purl_for,
)

# Debian source package → NVD CPE (vendor, product). Curated: a CPE match needs an explicit identity, not a name
# that happens to look alike ("python3-requests" is not "python").
CPE_PRODUCTS: Dict[str, List[Tuple[str, str]]] = {
    "openssh": [("openbsd", "openssh")], "openssl": [("openssl", "openssl")],
    "sudo": [("sudo_project", "sudo"), ("todd_miller", "sudo")], "bash": [("gnu", "bash")],
    "glibc": [("gnu", "glibc")], "curl": [("haxx", "curl"), ("haxx", "libcurl")],
    "nginx": [("f5", "nginx"), ("nginx", "nginx")], "apache2": [("apache", "http_server")],
    "linux": [("linux", "linux_kernel")], "systemd": [("systemd_project", "systemd")],
    "zlib": [("zlib", "zlib")], "xz-utils": [("tukaani", "xz")], "libxml2": [("xmlsoft", "libxml2")],
    "expat": [("libexpat_project", "libexpat")], "git": [("git-scm", "git")], "vim": [("vim", "vim")],
    "tar": [("gnu", "tar")], "gnutls28": [("gnu", "gnutls")], "krb5": [("mit", "kerberos_5")],
    "libgcrypt20": [("gnupg", "libgcrypt")], "gnupg2": [("gnupg", "gnupg")], "sqlite3": [("sqlite", "sqlite")],
    "openldap": [("openldap", "openldap")], "util-linux": [("kernel", "util-linux")], "wget": [("gnu", "wget")],
    "rsync": [("samba", "rsync")], "pam": [("linux-pam", "linux-pam")], "shadow": [("shadow-maint", "shadow")],
    "libssh": [("libssh", "libssh")], "tailscale": [("tailscale", "tailscale")],
    "python3.11": [("python", "python")], "python3.12": [("python", "python")], "python3.13": [("python", "python")],
    "postgresql-15": [("postgresql", "postgresql")], "postgresql-17": [("postgresql", "postgresql")],
    "docker.io": [("docker", "engine")], "containerd": [("linuxfoundation", "containerd")],
    "less": [("gnu", "less")], "ncurses": [("gnu", "ncurses")], "libarchive": [("libarchive", "libarchive")],
}
SUPPORTED_ECOSYSTEMS = ("Debian:", "Ubuntu:")
CLASS_WEIGHT = {"CONFIRMED_AFFECTED": 1.0, "LIKELY_AFFECTED": 0.7, "POSSIBLY_AFFECTED": 0.4,
                "UNKNOWN": 0.2, "NOT_AFFECTED": 0.0}
SEVERITY_SCORE = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5, "NONE": 0.0}
LOW_URGENCY = {"unimportant", "end-of-life", "negligible"}  # Debian urgency / Ubuntu priority


def query_ecosystems(ecosystem: Optional[str]) -> List[str]:
    """OSV ecosystems to query for an inventory, most specific first.

    Ubuntu LTS releases past standard support (14.04, 16.04, 18.04, ...) keep receiving security fixes only in
    Ubuntu Pro / ESM, which OSV publishes as ``Ubuntu:Pro:<release>:LTS``; the plain ``Ubuntu:14.04:LTS``
    ecosystem has no records at all. Both are queried so a host with or without ESM is evaluated."""
    if not ecosystem:
        return []
    out = [ecosystem]
    match = re.fullmatch(r"Ubuntu:(\d{2}\.\d{2}):LTS", ecosystem)
    if match:
        out.append(f"Ubuntu:Pro:{match.group(1)}:LTS")
    return out


def distro_label(ecosystem: str) -> str:
    if ":Pro:" in ecosystem:
        return f"Ubuntu Pro/ESM ({ecosystem})"
    return f"{ecosystem.split(':', 1)[0]} security tracker ({ecosystem})"


@dataclass
class SourceGroup:
    name: str
    version: str
    binaries: List[Dict[str, Any]]
    purl: str

    @property
    def exposure(self) -> str:
        if any(b.get("listening") for b in self.binaries):
            return "LISTENING"
        if any(b.get("running") for b in self.binaries):
            return "RUNNING"
        return "INSTALLED_ONLY"


@dataclass
class Candidate:
    agent_id: str
    cve_id: str
    group: SourceGroup
    classification: str
    method: str
    fixed_version: Optional[str]
    patch_status: str
    urgency: Optional[str] = None
    evidence: List[Dict[str, Any]] = field(default_factory=list)
    sources: List[Dict[str, Any]] = field(default_factory=list)
    nvd: Optional[Dict[str, Any]] = None
    kev: Optional[Dict[str, Any]] = None
    summary: Optional[str] = None
    published: Optional[str] = None
    modified: Optional[str] = None
    # Software beyond dpkg (None for dpkg packages)
    component_type: Optional[str] = None
    component_id: Optional[str] = None
    install_path: Optional[str] = None
    verification: Optional[str] = None
    cwe: Optional[List[str]] = None
    preconditions: Optional[List[Dict[str, Any]]] = None

    @property
    def dedup_key(self) -> str:
        if self.component_id:  # two copies of the same library in two paths are two findings
            return finding_key(self.agent_id, f"{self.group.name}@{self.component_id}", self.cve_id, self.group.version)
        return finding_key(self.agent_id, self.group.name, self.cve_id, self.group.version)

    @property
    def version_state(self) -> str:
        return f"{self.group.version}|{self.patch_status}"[:160]

    @property
    def severity(self) -> Optional[str]:
        return ((self.nvd or {}).get("cvss") or {}).get("severity")

    @property
    def priority(self) -> float:
        cvss = ((self.nvd or {}).get("cvss") or {}).get("score")
        base = cvss if isinstance(cvss, (int, float)) else SEVERITY_SCORE.get(self.severity or "", 5.0)
        score = base * 10 * CLASS_WEIGHT[self.classification]
        if self.kev and self.classification != "NOT_AFFECTED":
            score += 25
        if self.group.exposure == "LISTENING" and self.classification != "NOT_AFFECTED":
            score += 10
        if (self.urgency or "") in LOW_URGENCY:
            score *= 0.5
        return round(min(score, 125.0), 1)


def finding_key(agent_id: str, source_package: str, cve_id: str, installed_version: str) -> str:
    return hashlib.sha256(f"{agent_id}|{source_package}|{cve_id}|{installed_version}".encode()).hexdigest()


KERNEL_BUILD_PACKAGES = re.compile(r"^linux-(?:libc-dev|headers-.*|kbuild-.*|source-.*|support-.*)$")


def tracker_identity(pkg: Dict[str, Any]) -> Optional[Tuple[str, str]]:
    """(source package, version) as the distro security tracker names them.

    Signed kernel images are built from ``linux-signed-<arch>`` whose own version (6.12.118+1) is not the kernel's;
    the tracker follows source ``linux`` at the image's binary version (6.12.118-1). Kernel headers/build packages
    carry the kernel's CVEs without running kernel code, so they are left out instead of doubling every finding."""
    name = str(pkg.get("name") or "")
    source = str(pkg.get("source_name") or name).strip().lower()
    version = str(pkg.get("source_version") or pkg.get("version") or "").strip()
    if source == "linux" and KERNEL_BUILD_PACKAGES.match(name):
        return None
    if source.startswith("linux-signed"):
        return "linux", str(pkg.get("version") or "").strip()
    return source, version


def group_packages(packages: Iterable[Dict[str, Any]], ecosystem: str, codename: Optional[str]) -> List[SourceGroup]:
    groups: Dict[Tuple[str, str], SourceGroup] = {}
    for pkg in packages:
        identity = tracker_identity(pkg)
        if identity is None:
            continue
        name, version = identity
        if not name or not version:
            continue
        key = (name, version)
        if key not in groups:
            groups[key] = SourceGroup(name, version, [], purl_for(ecosystem, codename, name, version, "source"))
        groups[key].binaries.append(pkg)
    return list(groups.values())


def _ecosystems(ecosystem) -> List[str]:
    return list(ecosystem) if isinstance(ecosystem, (list, tuple)) else query_ecosystems(ecosystem)


def _distro_entry(record: Dict[str, Any], ecosystem, source: str) -> Optional[Dict[str, Any]]:
    """The record's statement for this source package, from the most specific ecosystem that has one."""
    for eco in _ecosystems(ecosystem):
        entry = next((a for a in record.get("affected") or [] if a["ecosystem"] == eco and a["name"] == source), None)
        if entry is not None:
            return entry
    return None


def _fixed_in(entry: Dict[str, Any]) -> Optional[str]:
    fixed = [e["fixed"] for rng in entry["ranges"] for e in rng if "fixed" in e]
    return fixed[-1] if fixed else None


def evaluate_distro(group: SourceGroup, record: Dict[str, Any], ecosystem: str) -> Dict[str, Any]:
    """Steps 3-4 for one distro tracker / advisory record."""
    entry = _distro_entry(record, ecosystem, group.name)
    if entry is None:
        return {"state": "NO_STATEMENT"}
    fixed = _fixed_in(entry)
    states = [in_ecosystem_range(group.version, rng) for rng in entry["ranges"]]
    if not entry["ranges"] or any(s is None for s in states):
        return {"state": "UNPARSEABLE", "fixed": fixed, "urgency": entry.get("urgency")}
    affected = any(states)
    esm = ":Pro:" in entry["ecosystem"] and bool(fixed) and "esm" in fixed.lower()
    if affected:
        patch = ("FIX_ESM_ONLY" if esm else "FIX_AVAILABLE") if fixed else "NO_FIX_YET"
    else:
        patch = "FIXED_IN_INSTALLED" if fixed else "NOT_APPLICABLE"
    return {"state": "AFFECTED" if affected else "NOT_AFFECTED", "fixed": fixed, "patch": patch,
            "urgency": entry.get("urgency"), "ranges": entry["ranges"], "ecosystem": entry["ecosystem"]}


def evaluate_cpe(group: SourceGroup, nvd: Dict[str, Any]) -> Dict[str, Any]:
    """Step 2 (CPE) + upstream range. Weak by design: distributions backport fixes without changing upstream."""
    products = set(CPE_PRODUCTS.get(group.name, []))
    if not products:
        return {"state": "NO_MAPPING"}
    upstream = deb_upstream(group.version)
    matches = [c for c in nvd.get("cpes") or [] if (c["vendor"], c["product"]) in products]
    if not matches:
        return {"state": "NO_CPE"}
    if not upstream:
        return {"state": "UNPARSEABLE"}
    for cpe in matches:
        try:
            if cpe.get("version") not in ("*", "-", None):
                hit = compare_upstream(upstream, cpe["version"].replace("\\", "")) == 0
            else:
                hit = True
                if cpe.get("versionStartIncluding"):
                    hit &= compare_upstream(upstream, cpe["versionStartIncluding"]) >= 0
                if cpe.get("versionStartExcluding"):
                    hit &= compare_upstream(upstream, cpe["versionStartExcluding"]) > 0
                if cpe.get("versionEndIncluding"):
                    hit &= compare_upstream(upstream, cpe["versionEndIncluding"]) <= 0
                if cpe.get("versionEndExcluding"):
                    hit &= compare_upstream(upstream, cpe["versionEndExcluding"]) < 0
                if not any(k.startswith("version") and k != "version" for k in cpe):
                    hit = False  # "every version" CPE without bounds is too vague to call a match
        except InvalidVersion:
            return {"state": "UNPARSEABLE"}
        if hit:
            return {"state": "IN_RANGE", "upstream": upstream, "cpe": cpe}
    return {"state": "OUT_OF_RANGE", "upstream": upstream, "cpe": matches[0]}


def correlate(agent_id: str, inventory: Dict[str, Any], packages: List[Dict[str, Any]], *,
              distro_records: Dict[Tuple[str, str], List[Dict[str, Any]]],
              nvd_records: Dict[str, Dict[str, Any]], kev: Dict[str, Dict[str, Any]],
              distro_by_cve: Optional[Dict[str, Dict[str, Any]]] = None,
              fetched_at: Optional[datetime] = None) -> List[Candidate]:
    """distro_records: {(source, version): OSV records the version query returned (they affect it)};
    nvd_records: {cve: parsed NVD}; distro_by_cve: {cve: DEBIAN-CVE-/UBUNTU-CVE- record fetched by id for the
    CVEs whose upstream CPE range matched, which is how a backported fix is recognised}."""
    distro_by_cve = distro_by_cve or {}
    ecosystem = inventory.get("ecosystem") or ""
    lookup = inventory.get("ecosystems") or query_ecosystems(ecosystem)
    stamp = fetched_at.isoformat() if fetched_at else None
    groups = group_packages(packages, ecosystem, inventory.get("codename"))
    if not ecosystem.startswith(SUPPORTED_ECOSYSTEMS):
        return []  # reported by the caller as an unsupported inventory, not as findings
    out: Dict[str, Candidate] = {}
    for group in groups:
        records = distro_records.get((group.name, group.version)) or []
        # Distro tracker / advisory path: one candidate per CVE, the most specific record wins.
        by_cve: Dict[str, List[Dict[str, Any]]] = {}
        for record in records:
            if record.get("withdrawn"):
                continue
            for cve in record["cve_ids"]:
                by_cve.setdefault(cve, []).append(record)
        for cve, recs in by_cve.items():
            recs.sort(key=lambda r: not r["id"].startswith(("DEBIAN-CVE-", "UBUNTU-CVE-")))
            record = recs[0]
            verdict = evaluate_distro(group, record, lookup)
            cand = _candidate(agent_id, cve, group, verdict, record, nvd_records.get(cve), kev.get(cve), stamp,
                              ecosystem)
            if cand:
                out[cand.dedup_key] = cand
        # Upstream CPE path: new NVD CVEs the distro tracker has not processed yet, plus backport rejection.
        for cve, nvd in nvd_records.items():
            if finding_key(agent_id, group.name, cve, group.version) in out:
                continue
            cpe = evaluate_cpe(group, nvd)
            if cpe["state"] != "IN_RANGE":
                continue
            record = distro_by_cve.get(cve)
            if record and _distro_entry(record, lookup, group.name):
                cand = _candidate(agent_id, cve, group, evaluate_distro(group, record, lookup), record, nvd,
                                  kev.get(cve), stamp, ecosystem)
                cand.evidence.insert(2, _cpe_step(cve, group, cpe, stamp))
                cand.method = "cpe_upstream+distro_tracker"
            else:
                cand = _cpe_candidate(agent_id, cve, group, cpe, nvd, kev.get(cve), stamp, ecosystem)
            out[cand.dedup_key] = cand
    return sorted(out.values(), key=lambda c: -c.priority)


def _exposure_step(group: SourceGroup) -> Dict[str, Any]:
    listening = sorted({p for b in group.binaries for p in b.get("listen_ports") or []})
    procs = sorted({p for b in group.binaries for p in b.get("processes") or []})[:5]
    detail = {"LISTENING": f"Tiến trình {', '.join(procs) or '?'} thuộc package đang lắng nghe cổng {listening}.",
              "RUNNING": f"Tiến trình {', '.join(procs) or '?'} thuộc package đang chạy, không lắng nghe cổng.",
              "INSTALLED_ONLY": "Không thấy tiến trình nào chạy file của package này lúc Agent thu thập inventory."}
    return {"step": "exposure_verification", "result": group.exposure, "source": "ENDPOINT_AGENT",
            "detail": detail[group.exposure]}


def _base_steps(group: SourceGroup, ecosystem: str) -> List[Dict[str, Any]]:
    return [
        {"step": "inventory", "result": "OBSERVED", "source": "ENDPOINT_AGENT",
         "detail": f"Agent báo cáo {', '.join(sorted(b['name'] for b in group.binaries)[:6])} "
                   f"(source {group.name} {group.version}) trên {ecosystem}."},
        {"step": "identity_normalization", "result": group.purl, "source": "DETERMINISTIC",
         "detail": "Gom binary package theo source package của distro; định danh bằng PURL."},
    ]


def _enrichment(cand: Candidate, nvd, kev, stamp):
    if nvd:
        cvss = nvd.get("cvss") or {}
        cand.evidence.append({"step": "cve_enrichment", "result": f"CVSS {cvss.get('score')} {cvss.get('severity')}"
                              if cvss else "no CVSS", "source": "NVD", "record_id": cand.cve_id, "fetched_at": stamp,
                              "detail": f"NVD trạng thái {nvd.get('status') or '?'}; vector {cvss.get('vector') or 'không có'}."})
        cand.sources.append({"source": "NVD", "id": cand.cve_id, "modified": nvd.get("modified"),
                             "url": f"https://nvd.nist.gov/vuln/detail/{cand.cve_id}", "fetched_at": stamp})
    if kev:
        cand.evidence.append({"step": "kev_enrichment", "result": "IN_KEV", "source": "CISA_KEV", "record_id": cand.cve_id,
                              "detail": f"CISA KEV thêm ngày {kev.get('date_added')}: đã bị khai thác ngoài thực tế ở "
                                        "đâu đó. Không có nghĩa là đã bị khai thác trên máy này."})
        cand.sources.append({"source": "CISA_KEV", "id": cand.cve_id, "date_added": kev.get("date_added"),
                             "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"})


def _candidate(agent_id, cve, group, verdict, record, nvd, kev, stamp, ecosystem) -> Optional[Candidate]:
    steps = _base_steps(group, ecosystem)
    state = verdict["state"]
    if state == "NO_STATEMENT":
        return None
    exposure = group.exposure
    if state == "UNPARSEABLE":
        cls, method = "UNKNOWN", "distro_tracker_unparseable"
    elif state == "AFFECTED":
        negligible = (verdict.get("urgency") or "") in LOW_URGENCY
        # Configuration check: the distro rating "unimportant" means its build/configuration is not exposed in
        # practice (e.g. an OpenSSH flaw that needs musl libc without PAM, while Debian uses glibc + PAM).
        cls = ("CONFIRMED_AFFECTED" if exposure in ("LISTENING", "RUNNING") and not negligible else "LIKELY_AFFECTED")
        method = "distro_tracker"
    else:
        cls, method = "NOT_AFFECTED", "distro_tracker"
    label = distro_label(verdict.get("ecosystem") or ecosystem)
    steps.append({"step": "affected_version_evaluation", "result": state, "source": "OSV", "record_id": record["id"],
                  "fetched_at": stamp,
                  "detail": (f"{label}: khoảng ảnh hưởng {verdict.get('ranges')}; so sánh dpkg với "
                             f"{group.version}" + (f"; bản vá {verdict['fixed']}" if verdict.get("fixed") else
                                                   "; chưa có bản vá") +
                             ("; bản vá chỉ phát hành qua Ubuntu Pro/ESM (cần đăng ký ESM)"
                              if verdict.get("patch") == "FIX_ESM_ONLY" else "") +
                             (f"; mức khẩn cấp của distro: {verdict['urgency']}" if verdict.get("urgency") else "") + ".")})
    if state == "NOT_AFFECTED" and verdict.get("fixed"):
        upstream = deb_upstream(group.version)
        steps.append({"step": "backport_validation", "result": "FIXED_IN_DISTRO", "source": "OSV", "record_id": record["id"],
                      "detail": f"Bản đã cài {group.version} >= bản vá của distro {verdict['fixed']} (dpkg). "
                                f"Phiên bản upstream {upstream} có thể vẫn nằm trong khoảng ảnh hưởng của NVD; "
                                "distro đã backport bản vá nên không bị ảnh hưởng."})
    if state == "AFFECTED":
        negligible = (verdict.get("urgency") or "") in LOW_URGENCY
        steps.append({"step": "configuration_verification", "result": "DISTRO_NEGLIGIBLE" if negligible else "NO_DISTRO_EXCEPTION",
                      "source": "OSV", "record_id": record["id"],
                      "detail": (f"Distro xếp mức '{verdict['urgency']}': cấu hình/bản build của distro thường không bị "
                                 "ảnh hưởng trên thực tế, nên không xếp XÁC NHẬN dù package đang chạy." if negligible else
                                 "Distro không ghi ngoại lệ cấu hình; cấu hình dịch vụ cụ thể của máy chưa được Agent thu thập.")})
    steps.append(_exposure_step(group))
    cand = Candidate(agent_id, cve, group, cls, method, verdict.get("fixed"), verdict.get("patch", "UNKNOWN"),
                     verdict.get("urgency"), steps, [{"source": "OSV", "id": record["id"], "modified": record.get("modified"),
                                                      "url": _url(record["id"]), "fetched_at": stamp}],
                     nvd, kev, (record.get("summary") or (nvd or {}).get("description") or record.get("details")),
                     record.get("published") or (nvd or {}).get("published"),
                     (nvd or {}).get("modified") or record.get("modified"))
    _enrichment(cand, nvd, kev, stamp)
    return cand


def cpe_hits(packages: List[Dict[str, Any]], inventory: Dict[str, Any],
             nvd_records: Dict[str, Dict[str, Any]]) -> List[Tuple[str, str]]:
    """(cve, source package) pairs whose upstream CPE range matches: these need a distro lookup by CVE id."""
    groups = group_packages(packages, inventory.get("ecosystem") or "", inventory.get("codename"))
    return sorted({(cve, g.name) for g in groups for cve, nvd in nvd_records.items()
                   if evaluate_cpe(g, nvd)["state"] == "IN_RANGE"})


def _cpe_step(cve, group, cpe, stamp):
    bounds = {k: v for k, v in cpe["cpe"].items() if k.startswith("version")}
    return {"step": "cpe_matching", "result": "IN_RANGE", "source": "NVD", "record_id": cve, "fetched_at": stamp,
            "detail": f"CPE {cpe['cpe']['vendor']}:{cpe['cpe']['product']} khớp source {group.name} qua bảng định danh; "
                      f"upstream {cpe['upstream']} nằm trong khoảng {bounds}."}


def _cpe_candidate(agent_id, cve, group, cpe, nvd, kev, stamp, ecosystem) -> Candidate:
    steps = _base_steps(group, ecosystem)
    steps.append(_cpe_step(cve, group, cpe, stamp))
    steps.append({"step": "backport_validation", "result": "NO_DISTRO_STATEMENT", "source": "OSV",
                  "detail": f"Distro tracker chưa có nhận định cho {group.name} trên {ecosystem}; distro có thể đã "
                            "backport bản vá mà không đổi phiên bản upstream, nên chỉ là CÓ THỂ ảnh hưởng."})
    steps.append(_exposure_step(group))
    cand = Candidate(agent_id, cve, group, "POSSIBLY_AFFECTED", "cpe_upstream", None, "UNKNOWN", None, steps, [],
                     nvd, kev, nvd.get("description"), nvd.get("published"), nvd.get("modified"))
    _enrichment(cand, nvd, kev, stamp)
    return cand


def _url(record_id: str) -> Optional[str]:
    from app.services.vuln_intel.connectors import advisory_url
    return advisory_url(record_id)
