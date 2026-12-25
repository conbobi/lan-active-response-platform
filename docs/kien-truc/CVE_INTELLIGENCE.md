# Online CVE Intelligence & Continuous Vulnerability Monitoring

LARP correlates each Agent's package inventory with official vulnerability sources and produces findings.
Every finding has evidence. A finding is not an incident: a published CVE, even one listed in CISA KEV,
is never treated as exploitation of the host.

## 1. Data flow

```
Agent (no Internet)                 Manager (only component that reaches the Internet)
  package_inventory.collect()         ┌───────────── IntelHttpClient (allowlist, HTTPS, caps, retry, rate limit)
  dpkg-query, dpkg *.list,            │   NVD CVE API 2.0 · OSV (Debian/Ubuntu tracker, DSA/DLA/USN) · CISA KEV
  psutil (running / listening)        │
      │ PACKAGE_INVENTORY (6 h)       ▼
      └──────────────► inventory.store ──► vuln_* cache tables ◄── monitor.run_sync (schedule / manual)
                                │                    │
                                └─ cache-only re-correlation (after inventory changes)
                                                     ▼
                               correlation.correlate → VulnFinding (+ history, dedup) → Dashboard / AI / Markdown
```

## 2. Connectors (`manager/app/services/vuln_intel/connectors.py`)

| Connector | Source | Notes |
|---|---|---|
| `fetch_recent_cves` | NVD `lastModStartDate/EndDate` | 500 per page, follows `startIndex` until `totalResults`, window split at 120 days, page budget |
| `lookup_cve` | NVD `cveId=` | CVSS (v4.0 → v3.1 → v3.0, Primary first), CPE configurations, CWE |
| `query_package_vulnerabilities` | OSV `/v1/querybatch` | up to 1000 queries per batch, follows `next_page_token` |
| `get_osv_record` | OSV `/v1/vulns/{id}` | DEBIAN-CVE-*, UBUNTU-CVE-*, DSA/DLA/USN |
| `lookup_vendor_advisory` | OSV `/v1/query` (package) | DSA/DLA/USN for the source package that name the CVE, with fixed version |
| `fetch_kev_catalog` | CISA KEV JSON | rejected (cache kept) if fewer than 100 valid entries |
| `correlate_host_inventory` | `monitor.py` | runs the pipeline in §3 for one Agent |

`http.py` details:
- Exact host allowlist (`services.nvd.nist.gov`, `api.osv.dev`, `www.cisa.gov`). HTTPS only; no credentials or ports in the URL.
- Redirects are followed by hand, and only to another allowlisted HTTPS URL.
- Body size caps: 4 MB by default, 8 MB for KEV, 32 MB for NVD.
- Per-host token bucket. NVD allows 5 requests per 30 s, or 50 with the `NVD_API_KEY` environment variable.
- Retry with exponential backoff on timeouts, 5xx and 429. A 429 honours `Retry-After`; without it the client waits at least 6 s, because NVD counts a rolling window.
- IDs, CPEs, CVSS vectors and version strings are checked against strict patterns. Text fields are truncated and kept as data.
- The model never chooses a URL.

## 3. Correlation algorithm (`correlation.py`)

1. **Package identity normalization.** Binary packages are grouped by Debian source package and source
   version, because the tracker and DSA/DLA use source packages. Signed kernels (`linux-signed-amd64
   6.12.118+1`) map to source `linux` at the image version (`6.12.118-1`). Kernel header and build
   packages are left out.
2. **PURL / CPE matching.** Each group gets a PURL, such as
   `pkg:deb/debian/openssh@1:10.0p1-7+deb13u4?arch=source&distro=trixie`. CPE matching uses only the
   curated `CPE_PRODUCTS` table, never a comparison of names.
3. **Affected version evaluation.** OSV ECOSYSTEM ranges are re-evaluated locally with the dpkg algorithm
   (`versions.compare_deb`, identical to `dpkg --compare-versions` on 625 pairs). An unparseable version or
   range gives UNKNOWN.
4. **Distribution backport validation.** When an upstream CPE range matches, the `DEBIAN-CVE-<id>` record
   is fetched by ID. If the distro fixed version is lower than or equal to the installed version, the
   finding is NOT_AFFECTED with evidence `FIXED_IN_DISTRO`.
5. **Configuration and exposure verification.**
   - Exposure is read from the inventory: a running process executes a file of the package (RUNNING), and
     it holds a listen socket (LISTENING).
   - A distro urgency of `unimportant` or `end-of-life` caps the verdict at LIKELY. An example is an
     OpenSSH flaw that needs musl libc without PAM, while Debian uses glibc and PAM.
6. **CVE and KEV enrichment.** CVSS comes from NVD, within a lookup budget per run; KEV CVEs are looked up
   first. KEV raises priority and always alerts. It never means "exploited here".
7. **Finding.** The verdict, patch status, priority and every step are stored as evidence.

| Verdict | Rule |
|---|---|
| CONFIRMED_AFFECTED | the distro tracker says this release's version is affected, the component runs or listens, and the distro did not rate it negligible |
| LIKELY_AFFECTED | the distro says affected, but the component is not running, or the distro rated it negligible |
| POSSIBLY_AFFECTED | only the upstream CPE range matches, and the distro has no statement for this release |
| NOT_AFFECTED | the distro fixed version is lower than or equal to the installed version (backport), or the version is outside the range |
| UNKNOWN | the version or range cannot be parsed |

## 4. Monitoring (`monitor.py`)

**One sync run:**
- Refresh KEV.
- Fetch the NVD window since the last good run.
- Run the OSV batch for every distinct (ecosystem, source package, version).
- Fetch an OSV record only when it is new or its `modified` time changed; otherwise use the cache.
- Correlate each inventory, upsert findings, then apply retention.

**Deduplication.**
- The dedup key is `sha256(agent | source package | CVE | installed version)`, enforced by a unique constraint.
- When the verdict, patch status, fixed version or KEV status changes, the same row is updated and a
  `VulnFindingHistory` entry is written (`PATCH_PUBLISHED`, `KEV_ADDED`, `RESOLVED`, ...).

**Alerts.**
- The first correlation of an Agent creates a baseline and does not alert.
- After that, a new CVE alerts once if it is affected and not rated negligible.
- A CVE in KEV always alerts.
- Alerts are findings with `notified_at` set, plus a dashboard push. Nothing is sent to external webhooks.

**Offline fallback.** If a source fails, the run continues on cached data and is marked PARTIAL. Each
offline source is recorded with `cached_at`. Findings are kept: a missing record is not treated as "fixed".

**After an inventory change.** The Agent is re-correlated from the cache, without Internet access, so an
upgrade resolves its findings at once.

**Scheduler.** The scheduler checks every 5 minutes. It is **off by default**; an admin enables it and sets
the interval (default 6 h).

## 5. AI Foundation-Sec (`ai_analyst.py`)

Decision Trace stages: `VULN_FINDINGS_LOADED`, `INTEL_FRESHNESS`, `ENDPOINT_BEHAVIOR`, `PREVIOUS_FINDINGS`,
`ANSWER_GENERATION`, `ANSWER_VERIFICATION` (bounded revision) and `RESULT_SYNTHESIS`.

**What the model receives.**
- Numbered facts: an Agent-wide summary, the top findings with KEV findings always included, freshness,
  incidents within 30 days, and changes within 7 days.
- Source descriptions inside a DATA block marked untrusted.

**The verifier rejects:**
- a CVE that is not in the findings;
- a version or CVSS value that is not in the data;
- an ATT&CK technique without an incident that shows it;
- "the host was exploited";
- "patched/blocked/upgraded";
- an answer that cites no fact IDs.

**On rejection.** After the revision limit, the result is a deterministic summary with Agent-wide counts,
labelled "not AI".

## 6. API (`/api/v1/vuln-intel`)

| Method | Path | Role |
|---|---|---|
| GET | `/overview`, `/findings`, `/findings/{id}`, `/agents/{id}/inventory`, `/sync-runs`, `/settings` | any operator (Agent scope applies) |
| GET | `/agents/{id}/report.md` | any operator (Agent scope, audited) |
| POST | `/agents/{id}/analyses` | analyst / operator / admin (read-only AI, Agent scope) |
| GET | `/agents/{id}/analyses` | Agent scope |
| POST | `/sync` | **admin** (outbound requests, audited) |
| PUT | `/settings` | **admin** (audited) |
| GET | `/audit` | **admin** |

No endpoint accepts a URL. No endpoint runs a command on an Agent, changes a package or touches a firewall.

## 7. Database

The tables are `vuln_host_inventories`, `vuln_inventory_packages`, `vuln_intel_records`,
`vuln_package_queries`, `vuln_kev_entries`, `vuln_findings`, `vuln_finding_history`,
`vuln_intel_sync_runs`, `vuln_intel_settings` and `vuln_intel_audit_logs`.

- They are created at Manager startup by `create_all`; nothing that already exists is altered.
- Alembic migration: `f7a8b9c0d1e2_add_vuln_intel` (down_revision `e1f2a3b4c5d6`).
- Retention, configurable from 7 to 730 days: sync runs and resolved findings are deleted after the
  retention period; audit logs are kept about 6 months longer.

## 8. Assessment lifecycle per Agent (`assessment.py`, `orchestrator.py`)

Every step has an explicit state, so "0 findings" is never read as either "safe" or "failed".

| Step | States |
|---|---|
| Inventory | `INVENTORY_NOT_COLLECTED`, `_COLLECTING`, `_READY`, `_EMPTY`, `_STALE` (> 24 h), `_FAILED`, `UNSUPPORTED_PLATFORM` |
| Intelligence | `INTELLIGENCE_NOT_INITIALIZED`, `_SYNCING`, `_READY`, `_STALE`, `_FAILED` |
| Assessment | `ASSESSMENT_NOT_RUN`, `_RUNNING`, `_COMPLETED_WITH_FINDINGS`, `_COMPLETED_NO_MATCH`, `_PARTIAL`, `_FAILED` |

**Collector (Agent).**
- `dpkg-query -W -f '${Package}\t${Version}\t${Source}\t${Architecture}\t${Status}'` uses only fields every dpkg version
  knows. dpkg 1.17 (Ubuntu 14.04) prints `${db:Status-Status}` empty, which made the previous collector report
  0 packages without an error.
- When dpkg returns lines that cannot be parsed, the collector reports an error instead of 0 packages.
- Payload schema v2 adds `kernel_release`, `arch`, `listening_services` (port, process, owning package),
  `package_lists_updated_at` (apt lists mtime) and `request_id`.
- `collect_package_inventory` is the only Agent task. It is read-only, runs in the background (the heartbeat
  loop is never blocked), and is answered by `PACKAGE_INVENTORY` carrying the request id.

**Onboarding.**
- On heartbeats, after a 120 s grace period (the Agent sends its own inventory 60 s after connecting) and at most
  every 10 minutes, a connected Agent without a usable inventory gets one collection request.
- At most one request is active per Agent. Automatic attempts back off (5 min × 2^n) and stop after 3 a day.
- A request not answered in 180 s becomes `TIMEOUT`.
- If the Agent is offline or never reported the capability (older Agents), the request is recorded as `OFFLINE` or
  `UNSUPPORTED` with the reason, and no task is sent.

**After an inventory arrives.**
- If every package is in the cache, the Agent is assessed from the cache (no Internet).
- Otherwise, a targeted online sync runs for that Agent only, if the admin enabled automatic monitoring.
- Otherwise, the intelligence stays `NOT_INITIALIZED` and the dashboard says so.

**Ubuntu past standard support.** OSV has no records under `Ubuntu:14.04:LTS` for most packages: fixes are published
under `Ubuntu:Pro:14.04:LTS` (ESM). Both ecosystems are queried for every Ubuntu LTS. A fix whose version is ESM-only
gets patch status `FIX_ESM_ONLY`. Ubuntu's priority (`negligible` … `critical`) is read from the record's `Ubuntu`
severity.

**"Kiểm tra lỗ hổng ngay" (admin).** `POST /agents/{id}/assessments` runs:

```
AGENT_CAPABILITY_CHECK → INVENTORY_STATUS_CHECK → INVENTORY_COLLECTION (WAITING → COMPLETED | TIMEOUT | FAILED)
→ INTELLIGENCE_STATUS_CHECK → INTELLIGENCE_SYNC (targeted; SKIPPED when the cache is complete and fresh)
→ CVE_CORRELATION (COMPLETED | PARTIAL) → FINDINGS_PERSISTENCE → VULN_FINDINGS_LOADED → MODEL_ANALYSIS
→ CLAIM_VERIFICATION → RESULT_SYNTHESIS → REPORT_GENERATION
```

- When no fresh inventory can be collected, the run continues on the previous one and says so; it stops only
  when there is nothing to assess.
- When nothing matched, the model is not called (`SKIPPED`).
- If the AI step fails, the assessment and its findings stay.

**AI analysis request (`POST /agents/{id}/analyses`).**
- Before an assessment, it returns `{"status": "blocked", "reason", "message", "next_action"}` and creates no run.
- After an assessment with no match, it records a `COMPLETED` result ("Chưa phát hiện CVE phù hợp trong phạm vi dữ
  liệu và thời điểm kiểm tra") without the model.
- An identical request (same findings, 24 h) returns the existing run, so repeated clicks never pile up failed runs.

**Report.** Without a finished assessment, the report is labelled as a status report ("không phải báo cáo đánh giá").
Otherwise it adds:
- Agent information and listening services;
- assessment scope (evaluated vs total source packages, ecosystems);
- unchecked packages and evidence IDs (assessment, sync run, findings);
- limitations.

**New endpoints.**

| Method | Path | Role |
|---|---|---|
| GET | `/agents` | all registered Agents with their pipeline state |
| GET | `/agents/{id}/status` | state of every step, explanation, and which actions are possible (with the reason) |
| POST | `/agents/{id}/inventory-requests` | **admin**; idempotent |
| POST / GET | `/agents/{id}/assessments` | **admin** to start; Agent scope to read |

**Schema.**
- New tables: `vuln_inventory_requests`, `vuln_assessments`.
- New nullable columns on `vuln_host_inventories`. They are added at startup by `ensure_vuln_intel_schema`, and by the
  Alembic migration `a1b2c3d4e5f6`.

## 9. Software beyond dpkg (`agent/software_inventory.py`, `software.py`)

dpkg only knows packages. Services built by hand (for example under `/opt`) and libraries bundled inside an
application were invisible. On Metasploitable3 these were ProFTPD on port 21, UnrealIRCd on 6667/6697/8067, and
Apache Continuum on 8080 with 239 JARs.

**Agent (read-only, bounded).**
- Listening socket → PID → executable (SHA-256, mode, owner) → dpkg owner.
- Software outside dpkg is identified only from files under `/opt`, `/usr/local` or `/srv`. The binary is never run.
- Limits: file size caps, a 45 s time budget, and at most 600 JARs and 600 source files.
- Secrets in command lines are redacted (`-Dwrapper.key=<redacted>`).

| Detector | Facts collected |
|---|---|
| ProFTPD | `include/proftpd/version.h` (version), `config.h` (`PR_BUILD_OPTS`, `PR_USE_DSO`), module banners in the binary (`mod_copy/0.4`), shared module files, `LoadModule`/`<IfModule>` directives |
| UnrealIRCd | `include/version.h` (`PATCH1..5`) |
| C source tree (generic) | Macros expanding to `system/popen/exec*`, where they are used and under which preprocessor guard, ELF symbol tables of the matching `.o` and of the running executable (parsed in Python, no `nm`) |
| Java | Classpath and `WEB-INF/lib` JARs. Maven coordinates come only from `pom.properties` (never from the file name); `MANIFEST.MF` is kept as context. Entries are read in memory and capped at 64 KB. |

**Correlation (Manager).**
- NVD is queried by exact CPE name, built from a curated identity (`proftpd:proftpd`, `unrealircd:unrealircd`).
- OSV is queried by Maven coordinates.
- NVD's answer is a candidate list: each CVE is re-evaluated locally.

| Rule | Effect |
|---|---|
| CPE range re-evaluated locally | `CPE_OUT_OF_RANGE` → rejected |
| Windows in the advisory text ("6.0.0 before 6.2.7.1", "up to 1.3.5b", "4.0.13 and earlier") exclude the version | `ADVISORY_RANGE_EXCLUDES` → rejected (NVD's CPE for CVE-2026-114713 is `* < 6.2.7.1`) |
| Advisory names a module (`mod_copy`, `mod_tls`) | PRESENT (static or loaded) / ABSENT (not in build options, no banner, DSO off, no module file) / UNKNOWN |
| Advisory text names only other releases | version conflict → `NEEDS_VERIFICATION` |
| Advisory describes a modified distribution (Trojan/backdoor) | uses the build evidence level below |

**Verdicts.**

| Evidence | Verdict / verification |
|---|---|
| Version match only | POSSIBLY_AFFECTED / `VERSION_MATCH` |
| Module prerequisite present, service listening | CONFIRMED_AFFECTED / `PRECONDITIONS_VERIFIED` (conditions present; nothing was tried) |
| Module prerequisite unknown | POSSIBLY_AFFECTED / `NEEDS_VERIFICATION` |
| Module prerequisite absent | NOT_AFFECTED / `PRECONDITION_NOT_MET` |
| Maven, OSV lists the version, JAR loaded by a listening service | LIKELY_AFFECTED / `OSV_VERSION_LISTED` (POSSIBLY if not loaded) |

**Build evidence levels (from files only).**
- `SUSPICIOUS_SOURCE`: a macro expands to a command-execution call.
- `POTENTIALLY_BACKDOORED_BUILD`: that macro is used under a guard that is defined, so it is compiled in.
- `VERIFIED_MODIFIED_BUILD`: in addition, the object compiled from that file and the running executable (built after
  it in the same tree) import the call.
- `CONFIRMED_MALICIOUS_EXECUTION` is never derived from files. It needs observed behaviour.

**Weaknesses (not CVEs)** are stored in `vuln_host_weaknesses`:
- unsupported OS;
- legacy plaintext protocol;
- database listening on all interfaces;
- network service running as root;
- world-writable executable;
- suspicious code.

**Coverage.** Every service, unmanaged program and JAR gets a status: `ASSESSED`, `ASSESSED_VIA_PACKAGE`,
`UNASSESSED_UNIDENTIFIED`, `UNASSESSED_NO_COORDINATES` or `UNASSESSED_NO_INTEL`. While anything is unassessed, the
dashboard and the report never present "0 CVE" as safe.

**API.** `GET /agents/{id}/software` returns the coverage table, counters and weaknesses. `GET /components/{id}`
returns the evidence of one component: version file:line, build options, modules, source indicators, findings with
advisories.

**Decision Trace stages.** `SERVICE_EXECUTABLE_MAPPING`, `PACKAGE_OWNERSHIP`, `UNMANAGED_SOFTWARE_IDENTIFICATION`,
`PRODUCT_VERSION_VERIFICATION`, `SOFTWARE_CVE_LOOKUP`, `AFFECTED_CONDITION_CHECK`, `FALSE_POSITIVE_CHECK`,
`CONFIGURATION_WEAKNESS_CHECK`, `FINDING_VERIFICATION`.

**AI.**
- The model receives the software identity, hashes, indicator level, coverage and weaknesses.
- The prompt lists the only vulnerability IDs it may write.
- The verifier adds `no_certainty_upgrade`: a CVE called "confirmed" must be CONFIRMED_AFFECTED.
- "Backdoor was triggered" counts as an exploitation claim.

**Schema.**
- New tables: `vuln_software_components`, `vuln_host_weaknesses`.
- New nullable columns: `software` on inventories; `component_type`, `component_id`, `install_path`, `verification`,
  `cwe`, `preconditions` on findings.
- Applied by `ensure_vuln_intel_schema` and by the Alembic migration `b2c3d4e5f6a7`.

## 10. Known limitations

- Supported: Debian and Ubuntu (dpkg). Other distributions report "chưa hỗ trợ"; Linux Mint is not mapped.
- Software outside dpkg is evaluated only for products with a detector and a curated CPE identity (ProFTPD,
  UnrealIRCd) and for JARs with `pom.properties`; others are listed as unassessed (e.g. tailscaled, glassfish JARs
  without Maven metadata).
- Prerequisites are read only from what an advisory names (modules, modified distribution); other configuration
  conditions (e.g. TLS enabled) are not evaluated, so those CVEs stay at POSSIBLY_AFFECTED.
- Configuration verification uses the distro urgency only. Service configuration (sshd options, compiled-in
  modules) is not collected.
- The CPE path depends on a curated table of about 40 source packages, and NVD CPE data has errors. For
  example, CVE-2025-4598 (systemd) lists `linux_kernel` as vulnerable; LARP keeps it at POSSIBLY_AFFECTED.
- Without an `NVD_API_KEY`, CVSS is filled in gradually: 12 lookups per run.
- Exposure is a snapshot taken at inventory time, every 6 hours.
