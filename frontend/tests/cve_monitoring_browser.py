"""Browser test (production build, Chromium, mocked API) for Threat Intelligence / CVE Monitoring.

The mocked backend answers with the shapes of the real /api/v1/vuln-intel endpoints (values taken from the
live run against the VPS inventory). Checks: KPIs and data freshness, findings table and filters, finding
evidence/history, hostile source text rendered as text (no HTML injection, no javascript: links), AI analysis
through the shared "Quá trình phân tích" panel, Markdown report download, admin-only sync and schedule.
Run: npm run build && python tests/cve_monitoring_browser.py
"""
import json
import shutil
from functools import partial
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

import response_session_browser as base
from reasoning_trace_browser import ev, fulfil, snapshot

AGENT = "ip-172-31-32-238"
ROLE = {"value": "admin"}
calls = {"sync": 0, "analyses": 0, "report": 0, "classification": []}
HOSTILE = '<img src=x onerror="window.__pwned=1"> sshd in OpenSSH before 10.6p2 on Linux, when musl libc is used without PAM'

FINDINGS = [
    {"id": "f" * 31 + "1", "agent_id": AGENT, "cve_id": "CVE-2026-99679", "package": "linux-image-6.12.118+deb13-cloud-amd64",
     "source_package": "linux", "installed_version": "6.12.118-1", "fixed_version": None, "classification": "CONFIRMED_AFFECTED",
     "patch_status": "NO_FIX_YET", "method": "distro_tracker", "severity": "CRITICAL", "cvss_score": 9.4, "kev": False,
     "kev_date_added": None, "exposure": "RUNNING", "priority": 94.0, "distro_urgency": "not yet assigned",
     "cve_published_at": "2026-11-20T10:00:00Z", "cve_modified_at": "2026-11-27T10:00:00Z", "intel_fetched_at": "2026-11-29T01:43:00Z",
     "first_seen_at": "2026-11-29T01:43:00Z", "last_seen_at": "2026-11-29T01:43:00Z", "resolved_at": None},
    {"id": "f" * 31 + "2", "agent_id": AGENT, "cve_id": "CVE-2026-123158", "package": "openssh-client, openssh-server",
     "source_package": "openssh", "installed_version": "1:10.0p1-7+deb13u4", "fixed_version": None,
     "classification": "LIKELY_AFFECTED", "patch_status": "NO_FIX_YET", "method": "distro_tracker", "severity": "HIGH",
     "cvss_score": 8.1, "kev": True, "kev_date_added": "2026-11-09", "exposure": "LISTENING", "priority": 45.8,
     "distro_urgency": "unimportant", "cve_published_at": "2026-11-05T10:00:00Z", "cve_modified_at": "2026-11-10T10:00:00Z",
     "intel_fetched_at": "2026-11-29T01:43:00Z", "first_seen_at": "2026-11-29T01:43:00Z", "last_seen_at": "2026-11-29T01:43:00Z",
     "resolved_at": None},
]
DETAIL = {**FINDINGS[1], "summary": HOSTILE, "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
          "version_state": "1:10.0p1-7+deb13u4|NO_FIX_YET",
          "evidence": [
              {"step": "inventory", "result": "OBSERVED", "source": "ENDPOINT_AGENT", "detail": "Agent báo cáo openssh-server."},
              {"step": "affected_version_evaluation", "result": "AFFECTED", "source": "OSV", "detail": "Debian tracker (Debian:13): chưa có bản vá."},
              {"step": "configuration_verification", "result": "DISTRO_NEGLIGIBLE", "source": "OSV",
               "detail": "Debian xếp mức 'unimportant': không xếp XÁC NHẬN dù package đang chạy."},
              {"step": "exposure_verification", "result": "LISTENING", "source": "ENDPOINT_AGENT", "detail": "sshd lắng nghe cổng [22]."},
              {"step": "kev_enrichment", "result": "IN_KEV", "source": "CISA_KEV", "detail": "Không có nghĩa là đã bị khai thác trên máy này."}],
          "sources": [{"source": "OSV", "id": "DEBIAN-CVE-2026-123158", "url": "https://security-tracker.debian.org/tracker/CVE-2026-123158"},
                      {"source": "EVIL", "id": "x", "url": "javascript:window.__pwned=2"}],
          "history": [{"change": "CREATED", "old_value": None, "new_value": "CONFIRMED_AFFECTED", "detail": "Phương pháp distro_tracker",
                       "sync_run_id": "s1", "created_at": "2026-11-29T01:43:00Z"},
                      {"change": "CLASSIFICATION", "old_value": "CONFIRMED_AFFECTED", "new_value": "LIKELY_AFFECTED", "detail": None,
                       "sync_run_id": "s2", "created_at": "2026-11-29T01:55:00Z"}]}
OVERVIEW = {"counts": {"CONFIRMED_AFFECTED": 412, "LIKELY_AFFECTED": 936, "POSSIBLY_AFFECTED": 4, "NOT_AFFECTED": 8},
            "kev_affected": 1, "new_last_24h": 0, "affected_agents": [{"agent_id": AGENT, "findings": 1352}],
            "inventories": [{"agent_id": AGENT, "ecosystem": "Debian:13", "os": "debian 13", "packages": 414,
                             "received_at": "2026-11-29T01:40:00Z", "supported": True, "collector_errors": []}],
            "last_sync": {"id": "s2", "trigger": "manual", "actor": "admin", "status": "SUCCESS",
                          "started_at": "2026-11-29T01:55:00Z", "finished_at": "2026-11-29T02:01:00Z", "stats": {},
                          "source_status": {"CISA_KEV": {"status": "OK"}, "NVD": {"status": "OK"}, "OSV": {"status": "OK"}}, "errors": []},
            "last_successful_sync_at": "2020-01-01T00:00:00Z",  # old on purpose: the stale warning must show
            "kev_catalog": {"entries": 1808, "version": "2026.11.27", "fetched_at": "2026-11-29T01:43:00Z"},
            "settings": {"enabled": False, "interval_hours": 6, "retention_days": 180, "nvd_window_days": 2},
            "intelligence": {"state": "STALE", "last_success_at": "2020-01-01T00:00:00Z", "last_attempt_at": "2026-11-29T01:55:00Z",
                             "last_run": {"id": "s2", "status": "SUCCESS", "errors": []},
                             "sources": {k: {"state": "STALE", "label": k, "last_success_at": "2020-01-01T00:00:00Z",
                                             "cache_records": 10, "error": None, "progress": None} for k in ("NVD", "OSV", "CISA_KEV")}}}
SYNC_RUNS = [{"id": "s2", "trigger": "manual", "actor": "admin", "status": "SUCCESS", "started_at": "2026-11-29T01:55:00Z",
              "finished_at": "2026-11-29T02:01:00Z", "stats": {"new": 0, "new_alerts": 0, "updated": 78, "unchanged": 1282},
              "source_status": {"NVD": {"status": "OK"}, "OSV": {"status": "OK"}, "CISA_KEV": {"status": "OK"}}, "errors": []},
             {"id": "s1", "trigger": "manual", "actor": "admin", "status": "PARTIAL", "started_at": "2026-11-29T01:30:00Z",
              "finished_at": "2026-11-29T01:35:00Z", "stats": {"new": 1360, "new_alerts": 1, "baseline": 1359},
              "source_status": {"NVD": {"status": "OFFLINE"}, "OSV": {"status": "OK"}, "CISA_KEV": {"status": "OK"}},
              "errors": ["NVD: TOO_LARGE"]}]
RUN_ID = "run_vuln_1"
VULN_EVENTS = [
    ev(1, "run_started", "RUN", "RUNNING", "Bắt đầu phân tích CVE của Agent"),
    ev(2, "stage_started", "VULN_FINDINGS_LOADED", "RUNNING", "Đang đọc findings đã kiểm chứng.", "MANAGER_STORE"),
    ev(3, "stage_completed", "VULN_FINDINGS_LOADED", "COMPLETED", "Đọc 8 finding (tổng 1360 đang mở).", "MANAGER_STORE"),
    ev(4, "stage_completed", "INTEL_FRESHNESS", "COMPLETED", "Dữ liệu đồng bộ cách đây 10 phút.", "MANAGER_STORE"),
    ev(5, "stage_completed", "ENDPOINT_BEHAVIOR", "COMPLETED", "0 incident trong 30 ngày; MITRE có bằng chứng: không có.", "DETECTION_ENGINE"),
    ev(6, "stage_completed", "PREVIOUS_FINDINGS", "COMPLETED", "78 thay đổi trạng thái trong 7 ngày."),
    ev(7, "stage_completed", "ANSWER_GENERATION", "COMPLETED", "Mô hình trả lời (lần 1).", "AI_INFERENCE"),
    ev(8, "stage_completed", "ANSWER_VERIFICATION", "COMPLETED", "Lần 1: đạt 8/8 kiểm tra.",
       safe_result={"attempt": 1, "checks": [{"check_id": "no_invented_cve", "label": "Không tự tạo CVE ID", "passed": True, "detail": "ok"}]}),
    ev(9, "answer_delta", "RESULT_SYNTHESIS", "RUNNING", "Kernel 6.12.118-1 đang chạy có CVE chưa vá.", "AI_INFERENCE"),
    ev(10, "run_completed", "RUN", "COMPLETED", "Hoàn tất."),
]
VULN_RUN = {"analysis_run_id": RUN_ID, "run_id": RUN_ID, "task_type": "vulnerability_analysis", "agent_id": AGENT,
            "status": "COMPLETED", "model_name": "sec-q5:latest", "created_at": "2026-11-29T02:10:00Z",
            "completed_at": "2026-11-29T02:16:00Z",
            "result": {"task_type": "vulnerability_analysis", "conclusion": "Kernel 6.12.118-1 đang chạy có CVE chưa vá; CVE-2026-123158 nằm trong KEV nhưng Debian đánh giá không quan trọng.",
                       "conclusion_source": "AI_INFERENCE", "impact": "Cần theo dõi bản vá kernel.",
                       "recommendations": [{"text": "Theo dõi bản vá Debian cho linux.", "requires_approval": True}],
                       "verification_steps": ["dpkg-query -W openssh-server"],
                       "observed_facts": [{"fact_id": "F1", "statement": "Toàn Agent: 1360 finding đang mở.", "certainty": "OBSERVED",
                                           "evidence_ids": [], "source_type": "VULN_INTEL"}],
                       "validation_results": [{"check_id": "no_invented_cve", "label": "Không tự tạo CVE ID", "passed": True, "detail": "ok"}],
                       "limitations": ["Findings dựa trên inventory package; không phải bằng chứng khai thác."],
                       "model_name": "sec-q5:latest", "attempts": 1}}
REPORT = "# Báo cáo lỗ hổng — Agent ip-172-31-32-238\n\n## Tóm tắt\n\n| Phân loại | Số CVE |\n|---|---|\n"


def backend(route):
    url = urlsplit(route.request.url)
    path, query, method = url.path, parse_qs(url.query), route.request.method
    if path.endswith("/auth/me"):
        return fulfil(route, {"id": "u1", "username": "soc-admin", "role": ROLE["value"], "agent_scopes": []})
    if path.endswith("/vuln-intel/overview"):
        return fulfil(route, OVERVIEW)
    if path.endswith("/vuln-intel/findings"):
        classes = query.get("classification", [""])[0]
        calls["classification"].append(classes)
        items = [f for f in FINDINGS if not classes or f["classification"] in classes.split(",")]
        return fulfil(route, {"total": len(items), "items": items})
    if "/vuln-intel/findings/" in path:
        return fulfil(route, DETAIL)
    if path.endswith("/vuln-intel/sync-runs"):
        return fulfil(route, {"items": SYNC_RUNS})
    if path.endswith("/vuln-intel/sync") and method == "POST":
        calls["sync"] += 1
        return fulfil(route, {"status": "RUNNING", "sync_run_id": "s3"}, 202)
    if path.endswith("/vuln-intel/agents"):
        return fulfil(route, {"items": [{"agent_id": AGENT, "hostname": AGENT, "online": True, "last_seen": "2026-11-29T01:40:00Z",
                                         "inventory_state": "INVENTORY_READY", "packages": 414, "ecosystem": "Debian:13",
                                         "os": "debian 13", "assessment_status": "ASSESSMENT_COMPLETED_WITH_FINDINGS",
                                         "findings_affected": 1352}]})
    if path.endswith(f"/vuln-intel/agents/{AGENT}/status") or path.endswith(f"/vuln-intel/agents/{AGENT}/assessments"):
        return route.fulfill(status=404, headers={"content-type": "application/json"}, body='{"detail": "n/a"}')
    if path.endswith(f"/vuln-intel/agents/{AGENT}/analyses"):
        if method == "POST":
            calls["analyses"] += 1
            return fulfil(route, {"run_id": RUN_ID, "task_type": "vulnerability_analysis"}, 202)
        return fulfil(route, {"items": [VULN_RUN] if calls["analyses"] else []})
    if path.endswith(f"/vuln-intel/agents/{AGENT}/report.md"):
        calls["report"] += 1
        return route.fulfill(status=200, headers={"content-type": "text/markdown; charset=utf-8"}, body=REPORT)
    if path.endswith(f"/ai/runs/{RUN_ID}/trace"):
        return fulfil(route, snapshot(RUN_ID, VULN_RUN, VULN_EVENTS))
    if path.endswith(f"/ai/runs/{RUN_ID}/stream"):
        after = int(route.request.headers.get("last-event-id") or query.get("after_sequence", ["0"])[0])
        return fulfil(route, [e for e in VULN_EVENTS if e["sequence"] > after], sse=True)
    return base.backend(route)


def check(base_url):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("google-chrome"), headless=True)
        page = browser.new_page(accept_downloads=True)
        page.route("**/api/**", backend)
        page.goto(base_url + "/incidents/lab")
        dialog = page.get_by_role("dialog", name="Đăng nhập Dashboard")
        dialog.get_by_label("Tên đăng nhập").fill("soc-admin")
        dialog.get_by_label("Mật khẩu").fill("StrongPass123!")
        dialog.get_by_role("button", name="Đăng nhập", exact=True).click()
        expect(page.get_by_text("receipt-demo")).to_be_visible()

        page.get_by_role("link", name="Threat Intel / CVE").click()
        expect(page.get_by_role("heading", name="Threat Intelligence / CVE Monitoring")).to_be_visible()
        expect(page.get_by_test_id("kpi-confirmed")).to_contain_text("412")
        expect(page.get_by_test_id("kpi-kev")).to_contain_text("1")
        expect(page.get_by_test_id("intel-overall")).to_have_text("Đã cũ")
        expect(page.get_by_test_id("inventory-status")).to_contain_text("Debian:13")
        rows = page.get_by_test_id("finding-row")
        expect(rows).to_have_count(2)
        expect(rows.nth(1)).to_contain_text("KEV")

        rows.nth(1).click()
        detail = page.get_by_test_id("finding-detail")
        expect(detail.get_by_test_id("finding-evidence")).to_contain_text("Kiểm tra cấu hình")
        expect(detail).to_contain_text("Đổi phân loại")
        expect(detail).to_contain_text('<img src=x onerror="window.__pwned=1">')  # shown as text
        assert page.locator("img[src='x']").count() == 0
        expect(detail.get_by_role("link", name="OSV DEBIAN-CVE-2026-123158")).to_have_attribute(
            "href", "https://security-tracker.debian.org/tracker/CVE-2026-123158")
        assert detail.locator("a[href^='javascript:']").count() == 0
        assert page.evaluate("() => window.__pwned") is None

        analysis = page.get_by_test_id("vuln-analysis")
        analysis.get_by_test_id("vuln-analyze").click()
        expect(analysis.get_by_test_id("trace-run-status")).to_have_attribute("data-status", "COMPLETED")
        expect(analysis.get_by_test_id("trace-stage-ENDPOINT_BEHAVIOR")).to_be_visible()
        expect(analysis.get_by_test_id("vuln-answer-source")).to_contain_text("đã qua kiểm chứng")
        expect(analysis.get_by_test_id("vuln-answer-conclusion")).to_contain_text("CVE-2026-123158")
        assert calls["analyses"] == 1
        html = page.content()
        assert '"safe_result"' not in html and "<think>" not in html

        with page.expect_download() as info:
            analysis.get_by_test_id("vuln-report").click()
        assert info.value.suggested_filename == f"larp-cve-{AGENT}.md"
        expect(analysis.get_by_test_id("vuln-report-preview")).to_contain_text("Báo cáo")
        assert calls["report"] == 1

        expect(page.get_by_test_id("sync-history")).to_contain_text("Một phần (dùng cache)")
        page.get_by_test_id("sync-now").click()
        expect(page.get_by_text("Đã bắt đầu đồng bộ NVD / OSV / CISA KEV.")).to_be_visible()
        assert calls["sync"] == 1

        page.get_by_role("button", name="Đã loại (backport/ngoài khoảng)").click()
        expect(page.get_by_text("Không có finding nào khớp bộ lọc.")).to_be_visible()
        assert calls["classification"][-1] == "NOT_AFFECTED"

        # Analyst: reads everything, cannot sync or change the schedule.
        ROLE["value"] = "analyst"
        page.reload()
        expect(page.get_by_test_id("sync-panel")).to_contain_text("Chỉ SOC Admin đổi lịch hoặc đồng bộ.")
        expect(page.get_by_test_id("sync-now")).to_have_count(0)
        expect(page.get_by_test_id("sync-enabled")).to_be_disabled()
        print("CVE monitoring: KPIs/freshness, evidence+history, hostile text inert, AI trace, report download, admin-only sync: passed")
        browser.close()


class SpaFiles(base.DashboardFiles):
    def do_GET(self):
        if self.path.startswith("/cve-monitoring"):
            self.path = "/index.html"
        super().do_GET()


if __name__ == "__main__":
    dist = Path(__file__).resolve().parents[1] / "dist"
    if not (dist / "index.html").is_file():
        raise SystemExit("Build the frontend before running this browser test")
    handler = partial(SpaFiles, directory=dist)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            check(f"http://127.0.0.1:{server.server_port}")
        finally:
            server.shutdown()
            thread.join()
