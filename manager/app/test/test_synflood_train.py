"""Test script huấn luyện SYN flood bằng dữ liệu tổng hợp (không cần hping3/Ollama).

Kiểm: dựng cửa sổ từ mẫu thô khớp FEATURE_NAMES, chạy trọn pipeline (RF + 3 mốc
so sánh) và xuất model bundle + CSV + model_card (có sysctl), đếm cửa sổ theo nhãn.
"""
import importlib.util
import json
import os

import pytest

from app.services.detection.synflood.window_buffer import FEATURE_NAMES

_MODULE_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                            "scripts", "synflood_train.py")


def _load_module():
    spec = importlib.util.spec_from_file_location("synflood_train", _MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _session_lines(session_id, run_id, scenario, label, attack, n=14, start_ts=0.0):
    sysctl = {"tcp_syncookies": 1, "tcp_max_syn_backlog": 512, "somaxconn": 128}
    meta = {"type": "session", "session_id": session_id, "run_id": run_id,
            "scenario": scenario, "label": label, "host": "lab-victim",
            "sysctl": sysctl, "collector_version": "test"}
    lines = [meta]
    for i in range(n):
        if attack:
            sample = {"syn_recv": 280 + i, "established": 3, "passive_opens_delta": 20,
                      "syncookies_sent_delta": 3500 + 10 * i, "req_q_full_drop_delta": 40,
                      "listen_overflows_delta": 30, "listen_drops_delta": 30}
        else:
            sample = {"syn_recv": 1 + (i % 2), "established": 25, "passive_opens_delta": 6,
                      "syncookies_sent_delta": 0, "req_q_full_drop_delta": 0,
                      "listen_overflows_delta": 0, "listen_drops_delta": 0}
        rec = {"type": "sample", "session_id": session_id, "ts": start_ts + i, "interval_s": 1.0}
        rec.update(sample)
        lines.append(rec)
    return lines


def _write_dataset(path):
    runs = ["run_1_train", "run_2_train", "run_3_train", "run_4_holdout"]
    lines = []
    for r, run in enumerate(runs):
        lines += _session_lines("b_%d" % r, run, "normal", 0, attack=False, start_ts=1000.0 * r)
        lines += _session_lines("fc_%d" % r, run, "flash_crowd", 0, attack=False, start_ts=1000.0 * r + 100)
        lines += _session_lines("a_%d" % r, run, "syn_spoofed", 1, attack=True, start_ts=1000.0 * r + 200)
        lines += _session_lines("p_%d" % r, run, "syn_pulsing", 1, attack=True, start_ts=1000.0 * r + 300)
    with open(path, "w", encoding="utf-8") as handle:
        for obj in lines:
            handle.write(json.dumps(obj) + "\n")


def test_build_windows_matches_feature_names(tmp_path):
    mod = _load_module()
    data = os.path.join(tmp_path, "ds.jsonl")
    _write_dataset(data)
    sessions, samples = mod.load_sessions(data)
    df, trimmed = mod.build_windows(sessions, samples)
    assert not df.empty
    for name in FEATURE_NAMES:
        assert name in df.columns
    # Cửa sổ tấn công có syn_recv_max cao, cửa sổ lành thì thấp.
    assert df[df["label"] == 1]["syn_recv_max"].min() > df[df["label"] == 0]["syn_recv_max"].max()
    assert set(df["label"].unique()) == {0, 1}
    # Phiên tấn công (14 mẫu) bị bỏ 3s đầu + 3s cuối -> có cửa sổ bị loại ở rìa,
    # nhưng vẫn còn cửa sổ tấn công ở giữa. Chỉ kịch bản tấn công bị loại rìa.
    assert sum(trimmed.values()) > 0
    assert set(trimmed) <= {"syn_spoofed", "syn_pulsing"}


def test_full_training_pipeline_outputs(tmp_path):
    mod = _load_module()
    data = os.path.join(tmp_path, "ds.jsonl")
    _write_dataset(data)
    model_out = os.path.join(tmp_path, "synflood_rf.joblib")
    report_dir = os.path.join(tmp_path, "eval")
    rc = mod.main(["--data", data, "--model-out", model_out, "--report-dir", report_dir])
    assert rc == 0
    assert os.path.exists(model_out)
    csv_path = os.path.join(report_dir, "synflood_model_comparison.csv")
    card_path = os.path.join(report_dir, "model_card.json")
    assert os.path.exists(csv_path)
    assert os.path.exists(card_path)
    card = json.loads(open(card_path, encoding="utf-8").read())
    # Model card lưu sysctl + phiên bản sklearn + số cửa sổ theo nhãn.
    assert card["sysctl"]["tcp_syncookies"] == 1
    assert card["sysctl"]["tcp_max_syn_backlog"] == 512
    assert "sklearn_version" in card
    assert card["holdout_run"] == "run_4_holdout"
    # 4 mô hình đều có trong bảng kết quả.
    assert set(card["holdout_metrics"].keys()) == {
        "random_forest", "static_threshold", "logistic_regression", "decision_tree"}
    # Dữ liệu tách bạch rõ: RF phải bắt được tấn công trên holdout.
    assert card["holdout_metrics"]["random_forest"]["recall"] >= 0.9


def test_model_bundle_loads_in_detector(tmp_path):
    """Model huấn luyện xong phải nạp được bằng chính SynFloodDetector của Manager."""
    mod = _load_module()
    data = os.path.join(tmp_path, "ds.jsonl")
    _write_dataset(data)
    model_out = os.path.join(tmp_path, "synflood_rf.joblib")
    mod.main(["--data", data, "--model-out", model_out, "--report-dir", os.path.join(tmp_path, "eval")])
    from app.services.detection.synflood.detector import SynFloodDetector
    det = SynFloodDetector(model_path=model_out)
    assert det.has_model is True
    assert det.disabled_reason is None
