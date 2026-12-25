#!/usr/bin/env python3
"""Chạy lại bộ câu hỏi quản trị viên trên web (trợ lý CVE, hỏi–đáp sự cố) và Telegram, lưu NGUYÊN VĂN câu trả lời.

    LARP_USER=... LARP_PASS=... python3 scripts/qa_eval/run_eval.py <before|after> [cve] [incident] [telegram]

Kết quả: docs/bao-cao/qa-improvement-data/<before|after>/{cve,incident,telegram}.json. Mật khẩu chỉ đọc từ biến môi trường,
không ghi ra đâu. Chạy tuần tự (mô hình cục bộ chạy CPU, khoá đám mây có giới hạn tần suất).
Telegram được chạy bằng bot ghi lại bên trong container manager: không gửi gì tới Telegram, không bấm Xác nhận."""
import json, os, subprocess, sys, time, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
BASE = os.environ.get("LARP_API", "http://localhost:8005/api/v1")
Q = json.load(open(os.path.join(HERE, "questions.json"), encoding="utf-8"))
_tok = None


def _raw(method, path, body=None, headers=None, timeout=900):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, code = r.read().decode("utf-8", "replace"), r.status
    except urllib.error.HTTPError as e:
        raw, code = e.read().decode("utf-8", "replace"), e.code
    try:
        js = json.loads(raw)
    except Exception:
        js = raw
    return code, js, round(time.monotonic() - t0, 2)


def token():
    global _tok
    if not _tok:
        code, js, _ = _raw("POST", "/auth/login", {"username": os.environ["LARP_USER"], "password": os.environ["LARP_PASS"]})
        if code != 200:
            raise SystemExit(f"login failed HTTP {code}")
        _tok = js.get("access_token")
    return _tok


def api(method, path, body=None, timeout=900):
    return _raw(method, path, body, {"Authorization": "Bearer " + token()}, timeout)


def sse_chat(question, timeout=300):
    """POST /cve-agent/chat — đúng điểm cuối khung chat web dùng."""
    req = urllib.request.Request(BASE + "/cve-agent/chat", data=json.dumps({"question": question}).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer " + token()})
    t0 = time.monotonic()
    out = {"text": "", "first_token_s": None, "citations": None, "meta": None, "action": None, "suggestions": None, "error": None,
           "token_events": 0}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            ev = None
            for line in r:
                line = line.decode("utf-8", "replace").rstrip("\n")
                if line.startswith("event:"):
                    ev = line[6:].strip()
                elif line.startswith("data:"):
                    try:
                        d = json.loads(line[5:].strip())
                    except Exception:
                        d = {"raw": line[5:]}
                    if ev == "token":
                        out["token_events"] += 1
                        if out["first_token_s"] is None:
                            out["first_token_s"] = round(time.monotonic() - t0, 2)
                        out["text"] += d.get("text", "")
                    elif ev in ("citations", "meta", "action", "suggestions", "error"):
                        out[ev] = d
    except urllib.error.HTTPError as e:
        out["error"] = {"http": e.code, "body": e.read().decode("utf-8", "replace")[:500]}
    out["total_s"] = round(time.monotonic() - t0, 2)
    return out


def ask_incident(incident_id, question, timeout=900):
    t0 = time.monotonic()
    code, js, _ = api("POST", f"/ai/incidents/{incident_id}/questions", {"question": question})
    if code not in (200, 202):
        return {"http": code, "body": js, "total_s": round(time.monotonic() - t0, 2)}
    rid, tr = js.get("run_id"), None
    while time.monotonic() - t0 < timeout:
        _, tr, _ = api("GET", f"/ai/runs/{rid}/trace")
        st = str(((tr or {}).get("run") or {}).get("status") or "").upper()
        if st in ("COMPLETED", "FAILED", "CANCELLED", "TIMEOUT", "ERROR"):
            break
        time.sleep(1.0)
    return {"run_id": rid, "total_s": round(time.monotonic() - t0, 2), "trace": tr}


def save(phase, name, data):
    d = os.path.join(ROOT, "docs", "bao-cao", "qa-improvement-data", phase)
    os.makedirs(d, exist_ok=True)
    json.dump(data, open(os.path.join(d, name + ".json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)


def run_cve(phase):
    res = []
    for grp, q in Q["cve"]:
        r = sse_chat(q)
        res.append({"group": grp, "question": q, **r})
        print("cve |", q, "|", r["total_s"], "s |", r["text"][:90].replace("\n", " "), flush=True)
        save(phase, "cve", res)
        time.sleep(2)


def run_incident(phase):
    res = []
    plan = [("REV", q) for q in Q["incident_core"] + Q["incident_extra"]] + [(k, q) for k in ("WEB", "SPIKE") for q in Q["incident_core"]]
    for key, q in plan:
        r = ask_incident(Q["incidents"][key], q)
        run = ((r.get("trace") or {}).get("run") or {})
        result = run.get("result") or {}
        ev = (r.get("trace") or {}).get("events", [])
        res.append({"incident_key": key, "incident_id": Q["incidents"][key], "question": q, "total_s": r.get("total_s"),
                    "status": run.get("status"), "tier": result.get("tier"), "intents": result.get("intents"),
                    "conclusion": result.get("conclusion"), "recommendations": result.get("recommendations"),
                    "model_name": result.get("model_name") or run.get("model_name"), "fallback_reason": result.get("fallback_reason"),
                    "providers": sorted({str((e.get("safe_result") or {}).get("provider")) for e in ev if (e.get("safe_result") or {}).get("provider")}),
                    "result": result})
        print("inc |", key, q, "|", r.get("total_s"), "s tier", result.get("tier"), "|", str(result.get("conclusion"))[:100], flush=True)
        save(phase, "incident", res)
        time.sleep(1.5)


def run_telegram(phase):
    items = [{"kind": "callback", "value": v} for v in Q["telegram_callbacks"]] + [{"kind": "message", "value": v} for v in Q["telegram_messages"]]
    subprocess.run(["docker", "cp", os.path.join(HERE, "tg_recording_bot.py"), "larp-manager-1:/tmp/tg_recording_bot.py"], check=True, capture_output=True)
    p = subprocess.run(["docker", "exec", "larp-manager-1", "python", "/tmp/tg_recording_bot.py", json.dumps(items, ensure_ascii=False)],
                       capture_output=True, text=True, timeout=7200)
    i = p.stdout.find("@@JSON@@")
    if i < 0:
        raise SystemExit("telegram run failed: " + p.stderr[-800:])
    data = json.loads(p.stdout[i + 8:])
    save(phase, "telegram", data)
    for x in data:
        m = [o for o in x["out"] if o["type"] == "message"]
        print("tg |", x["input"], "|", x["elapsed_s"], "s |", (m[-1]["text"][-140:].replace("\n", " ") if m else x["out"]), flush=True)


if __name__ == "__main__":
    phase = sys.argv[1]
    assert phase in ("before", "after")
    parts = sys.argv[2:] or ["cve", "incident", "telegram"]
    for part in parts:
        {"cve": run_cve, "incident": run_incident, "telegram": run_telegram}[part](phase)
