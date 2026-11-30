"""Browser test (production build, Chromium) for the per-Agent Vulnerability Assessment panel.

The API bodies are not hand-written: ``tests/fixtures/vuln_assessment_states.json`` holds the real responses of the
Manager's endpoints, captured by ``manager/app/test/capture_assessment_ui_fixture.py`` from the real backend running
the recorded lab host (Ubuntu 14.04) through: a new Agent, an inventory without intelligence, and a finished
"Kiểm tra lỗ hổng ngay" (trace, status, findings, report). Only the transport is replayed here.
Checks: states and explanations per stage, buttons enabled only when the action is possible (with the reason), no AI
run for a new Agent, the assessment trace with WAITING → COMPLETED inventory collection, final state and report kind.
Run: npm run build && python tests/vuln_assessment_browser.py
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
from cve_monitoring_browser import OVERVIEW, SYNC_RUNS, SpaFiles
from reasoning_trace_browser import fulfil

DATA = json.loads((Path(__file__).parent / "fixtures" / "vuln_assessment_states.json").read_text(encoding="utf-8"))
AGENT = DATA["agent_id"]
STATE = {"name": "new_agent", "role": "admin"}
calls = {"inventory": 0, "assess": 0, "analyses": 0, "trace": 0}
RUN = DATA["assessed"]["trace"]["run"]
EVENTS = DATA["assessed"]["trace"]["events"]


def current():
    return DATA[STATE["name"]]


def backend(route):
    url = urlsplit(route.request.url)
    path, query, method = url.path, parse_qs(url.query), route.request.method
    if path.endswith("/auth/me"):
        return fulfil(route, {"id": "u1", "username": "soc-admin", "role": STATE["role"], "agent_scopes": []})
    if path.endswith("/vuln-intel/overview"):
        return fulfil(route, current()["overview"])
    if path.endswith("/vuln-intel/agents"):
        return fulfil(route, current()["agents"])
    if path.endswith(f"/vuln-intel/agents/{AGENT}/status"):
        status = json.loads(json.dumps(current()["status"]))
        if STATE["role"] != "admin":  # what the backend computes for a non-admin
            for key in ("collect_inventory", "sync_intelligence", "assess_now"):
                status["actions"][key] = {"enabled": False, "reason": "Chỉ SOC Admin thực hiện được."}
        return fulfil(route, status)
    if path.endswith(f"/vuln-intel/agents/{AGENT}/assessments"):
        if method == "POST":
            calls["assess"] += 1
            STATE["name"] = "assessed"
            return fulfil(route, DATA["assessed"]["start"], 202)
        if STATE["name"] in ("assessed", "interrupted"):
            return fulfil(route, current()["assessments"])
        return fulfil(route, {"items": [], "runs": []})
    if path.endswith(f"/vuln-intel/agents/{AGENT}/inventory-requests") and method == "POST":
        calls["inventory"] += 1
        return fulfil(route, {"request": {"id": "r" * 32, "status": "SENT", "reason": "MANUAL", "error": None}}, 202)
    if path.endswith(f"/vuln-intel/agents/{AGENT}/analyses"):
        if method == "POST":
            calls["analyses"] += 1
            return fulfil(route, current()["analysis"], 202)
        return fulfil(route, {"items": []})
    if path.endswith(f"/vuln-intel/agents/{AGENT}/software"):
        if STATE["name"] in ("assessed", "interrupted"):
            return fulfil(route, DATA["assessed"]["software"])
        return fulfil(route, {"agent_id": AGENT, "collected": False, "coverage": None, "rows": [], "weaknesses": []})
    if "/vuln-intel/components/" in path:
        return fulfil(route, DATA["assessed"]["components"][path.rsplit("/", 1)[1]])
    if path.endswith("/vuln-intel/findings"):
        return fulfil(route, DATA["assessed"]["findings"] if STATE["name"] == "assessed" else {"total": 0, "items": []})
    if path.endswith("/vuln-intel/sync-runs"):
        return fulfil(route, {"items": SYNC_RUNS})
    if STATE["name"] == "interrupted" and path.endswith(f"/ai/runs/{DATA['interrupted']['trace']['run']['run_id']}/trace"):
        return fulfil(route, DATA["interrupted"]["trace"])
    if path.endswith(f"/ai/runs/{RUN['run_id']}/trace"):
        calls["trace"] += 1
        if calls["trace"] == 1:  # first read: still running, inventory collection waiting on the Agent
            return fulfil(route, {"run": {**RUN, "status": "RUNNING", "result": None}, "events": EVENTS[:6]})
        return fulfil(route, DATA["assessed"]["trace"])
    if path.endswith(f"/ai/runs/{RUN['run_id']}/stream"):
        after = int(route.request.headers.get("last-event-id") or query.get("after_sequence", ["0"])[0])
        return fulfil(route, [e for e in EVENTS if e["sequence"] > after], sse=True)
    return base.backend(route)


def check(base_url):
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("google-chrome"), headless=True)
        page = browser.new_page()
        page.route("**/api/**", backend)
        page.goto(base_url + "/incidents/lab")
        dialog = page.get_by_role("dialog", name="Đăng nhập Dashboard")
        dialog.get_by_label("Tên đăng nhập").fill("soc-admin")
        dialog.get_by_label("Mật khẩu").fill("StrongPass123!")
        dialog.get_by_role("button", name="Đăng nhập", exact=True).click()
        expect(page.get_by_text("receipt-demo")).to_be_visible()

        # 1. New Agent: registered, online, nothing collected yet.
        page.goto(base_url + f"/cve-monitoring?agent={AGENT}")
        panel = page.get_by_test_id("agent-assessment")
        expect(page.get_by_test_id("agent-chip")).to_contain_text("Chưa thu thập")
        expect(panel.get_by_test_id("agent-online")).to_contain_text("Online")
        expect(panel.get_by_test_id("state-inventory")).to_contain_text("Chưa thu thập")
        expect(panel.get_by_test_id("state-assessment")).to_contain_text("Chưa đánh giá")
        expect(panel.get_by_test_id("assessment-explanation")).to_contain_text("Agent chưa có dữ liệu kiểm kê phần mềm")
        analyze = page.get_by_test_id("vuln-analysis").get_by_test_id("vuln-analyze")
        expect(analyze).to_be_disabled()  # no "try your luck" button: nothing to analyse yet
        expect(page.get_by_test_id("vuln-analyze-reason")).to_contain_text("Thu thập inventory")
        expect(panel.get_by_test_id("btn-collect-inventory")).to_be_enabled()
        expect(page.get_by_test_id("intel-overall")).to_have_text("Chưa đồng bộ lần nào")
        expect(page.get_by_test_id("kpi-not-assessed")).to_contain_text("không có nghĩa là an toàn")
        panel.get_by_test_id("btn-collect-inventory").click()
        expect(panel.get_by_test_id("assessment-message")).to_contain_text("Đã gửi tác vụ thu thập inventory")
        assert calls["inventory"] == 1 and calls["analyses"] == 0

        # 2. Inventory arrived, intelligence never synced: says so, points to the sync.
        STATE["name"] = "no_intel"
        page.reload()
        panel = page.get_by_test_id("agent-assessment")
        expect(panel.get_by_test_id("state-inventory")).to_contain_text("Sẵn sàng")
        expect(panel.get_by_test_id("state-inventory")).to_contain_text("12 package")
        expect(panel.get_by_test_id("state-intel")).to_contain_text("Chưa đồng bộ")
        expect(panel.get_by_test_id("assessment-explanation")).to_contain_text("Đồng bộ CVE intelligence")
        expect(panel.get_by_test_id("btn-sync-intel")).to_be_enabled()

        # 3. Kiểm tra lỗ hổng ngay: the real trace of the backend run, then the final state.
        panel.get_by_test_id("btn-assess-now").click()
        expect(panel.get_by_test_id("trace-run-status")).to_have_attribute("data-status", "COMPLETED")
        expect(panel.get_by_test_id("assessment-progress")).to_have_text("Đã hoàn tất")
        for stage in ("AGENT_CAPABILITY_CHECK", "INVENTORY_COLLECTION", "INTELLIGENCE_SYNC", "CVE_CORRELATION",
                      "FINDINGS_PERSISTENCE", "MODEL_ANALYSIS", "CLAIM_VERIFICATION", "REPORT_GENERATION"):
            expect(panel.get_by_test_id(f"trace-stage-{stage}")).to_be_visible()
        expect(panel.get_by_test_id("trace-stage-INVENTORY_COLLECTION")).to_contain_text("Agent trả 12 package")
        expect(panel.get_by_test_id("trace-stage-INVENTORY_COLLECTION")).to_contain_text("không thuộc dpkg")
        expect(panel.get_by_test_id("state-assessment")).to_contain_text("Hoàn tất — có CVE phù hợp")
        expect(panel.get_by_test_id("state-intel")).to_contain_text("Đủ mới")
        expect(panel.get_by_test_id("state-findings")).to_contain_text(str(DATA["assessed"]["status"]["findings"]["affected"]))
        for stage in ("SERVICE_EXECUTABLE_MAPPING", "UNMANAGED_SOFTWARE_IDENTIFICATION", "FALSE_POSITIVE_CHECK", "FINDING_VERIFICATION"):
            expect(panel.get_by_test_id(f"trace-stage-{stage}")).to_be_visible()
        expect(panel.get_by_test_id("trace-stage-PACKAGE_OWNERSHIP")).to_contain_text("không thuộc package nào")

        # Software Inventory Coverage: services → executables → package / unmanaged identity → CVE status.
        cov = page.get_by_test_id("software-coverage")
        expect(cov.get_by_test_id("coverage-metrics")).to_contain_text("176/243 thành phần đã đánh giá")
        expect(cov.get_by_test_id("coverage-metrics")).to_contain_text("không có nghĩa là an toàn")
        ftp = cov.get_by_test_id("coverage-row").filter(has_text="/opt/proftpd/sbin/proftpd")
        expect(ftp).to_contain_text("ngoài dpkg")
        expect(ftp).to_contain_text("1.3.5")
        expect(ftp).to_contain_text("Đã đánh giá")
        cov.get_by_test_id("coverage-filter-unmanaged").click()
        expect(cov.get_by_test_id("coverage-row").filter(has_text="/usr/sbin/sshd")).to_have_count(0)
        expect(cov.get_by_test_id("coverage-row").filter(has_text="/opt/unrealircd/Unreal3.2/src/ircd")).to_have_count(1)
        cov.get_by_test_id("coverage-row").filter(has_text="/opt/unrealircd/Unreal3.2/src/ircd").get_by_test_id("coverage-evidence").click()
        evidence = cov.get_by_test_id("component-evidence")
        expect(evidence).to_contain_text("960b26d5a8cb6f7049e0d569b222d7f87de0c4390b75fc75b84096e41e0d0d03")
        expect(evidence.get_by_test_id("source-indicators")).to_contain_text("s_bsd.c:1436")
        expect(evidence.get_by_test_id("source-indicators")).to_contain_text("không phải bằng chứng đã bị khai thác")
        expect(evidence.get_by_test_id("component-finding").filter(has_text="CVE-2010-2075")).to_contain_text("Bản build bị sửa đã xác minh")
        assert evidence.locator("a[href^='javascript:']").count() == 0
        cov.get_by_test_id("coverage-filter-unassessed").click()
        expect(cov.get_by_test_id("coverage-row").filter(has_text="/usr/local/sbin/tailscaled")).to_have_count(1)
        cov.get_by_test_id("coverage-filter-all").click()
        cov.get_by_test_id("coverage-show-jars").check()
        expect(cov.get_by_test_id("coverage-row").filter(has_text="struts2-core")).to_have_count(1)
        expect(cov.get_by_test_id("weaknesses")).to_contain_text("Bản build bị chỉnh sửa (đã xác minh)")
        expect(cov.get_by_test_id("weaknesses")).to_contain_text("hết hỗ trợ chuẩn")
        expect(panel.get_by_test_id("state-report")).to_contain_text("Báo cáo đánh giá")
        expect(panel.get_by_test_id("vuln-answer-source")).to_contain_text("đã qua kiểm chứng")
        expect(page.get_by_test_id("finding-row").first).to_be_visible()
        assert calls["assess"] == 1
        html = page.content()
        assert '"safe_result"' not in html and "<think>" not in html

        page.reload()  # the page re-reads the real per-source state after the check
        panel = page.get_by_test_id("agent-assessment")
        expect(page.get_by_test_id("intel-source-CISA_KEV")).to_contain_text("Thành công")
        expect(page.get_by_test_id("intel-source-OSV")).to_contain_text("Thành công")
        expect(page.get_by_test_id("intel-source-NVD")).to_contain_text("Chưa đồng bộ lần nào")  # targeted run skips NVD
        expect(page.get_by_test_id("intel-overall")).to_have_text("Một phần")
        expect(page.get_by_test_id("kpi-not-assessed")).to_have_count(0)
        expect(panel.get_by_test_id("assessment-stats")).to_contain_text("Phần mềm ngoài dpkg đã đánh giá: 176/243")

        # 4. Manager restarted during a check: INTERRUPTED (real recovery path), retry offered, trace reachable.
        STATE["name"] = "interrupted"
        page.reload()
        panel = page.get_by_test_id("agent-assessment")
        expect(panel.get_by_test_id("state-assessment")).to_contain_text("Bị gián đoạn")
        expect(panel.get_by_test_id("assessment-failure")).to_contain_text("Manager khởi động lại")
        expect(panel.get_by_test_id("btn-assess-now")).to_have_text("Thử lại")
        expect(panel.get_by_test_id("btn-assess-now")).to_be_enabled()
        panel.get_by_test_id("btn-view-trace").click()
        expect(panel.get_by_test_id("trace-run-status")).to_have_attribute("data-status", "FAILED")

        # 5. Analyst: reads the same state; Agent tasks and sync stay admin-only, with the reason shown.
        STATE["role"] = "analyst"
        page.reload()
        panel = page.get_by_test_id("agent-assessment")
        for button in ("btn-collect-inventory", "btn-sync-intel", "btn-assess-now"):
            expect(panel.get_by_test_id(button)).to_be_disabled()
            expect(panel.get_by_test_id(button)).to_have_attribute("title", "Chỉ SOC Admin thực hiện được.")
        expect(panel).to_contain_text("Chỉ SOC Admin gửi tác vụ tới Agent hoặc đồng bộ.")
        print("Vulnerability assessment: new agent/no intel/assessed states, gated buttons, real trace, analyst view: passed")
        browser.close()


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
