#!/usr/bin/env python3
"""Huấn luyện + đánh giá mô hình phát hiện SYN flood (chạy TRONG container Manager).

Đọc dữ liệu thô có nhãn do agent/synflood_collect.py thu, DỰNG ĐẶC TRƯNG BẰNG ĐÚNG
WindowBuffer của Manager (app.services.detection.synflood.window_buffer) nên khớp
hệt lúc chạy thật. Chia theo lượt: run_1/2/3 huấn luyện, run_4_holdout để đánh giá
(GroupKFold theo run_id lúc chọn tham số).

Ngoài Random Forest còn chạy 3 mốc so sánh trên CÙNG tập holdout:
  - Ngưỡng tĩnh trên từng đặc trưng (chọn đặc trưng + ngưỡng tốt nhất trên train)
  - Hồi quy logistic (chuẩn hóa đặc trưng)
  - Cây quyết định
Xuất: model bundle joblib (kèm sklearn_version + sysctl + feature_names),
bảng kết quả CSV, và ma trận nhầm lẫn PNG (nếu có matplotlib).

Chạy:
  docker compose exec manager python scripts/synflood_train.py \
      --data /models/synflood_dataset.jsonl \
      --model-out /models/synflood_rf.joblib \
      --report-dir /models/synflood_eval
"""

import argparse
import collections
import json
import os
import sys
from datetime import datetime, timezone

import numpy as np
import pandas as pd

# Đặc trưng + cửa sổ DÙNG CHUNG với lúc Manager chạy thật (parity train/inference).
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from app.services.detection.synflood.window_buffer import FEATURE_NAMES, WindowBuffer  # noqa: E402

HOLDOUT_RUN = "run_4_holdout"

# Giảm nhiễu nhãn: với PHIÊN TẤN CÔNG (label=1), bỏ các cửa sổ rơi vào 3 giây đầu
# và 3 giây cuối phiên — lúc đó hping3 thường chưa lên nhịp hoặc vừa bị tắt, nên
# cửa sổ thực chất còn "lành" mà vẫn bị gắn nhãn 1. Phiên lành (label=0) giữ nguyên.
EDGE_TRIM_SECONDS = 3.0


# ----------------------------- đọc & dựng cửa sổ ---------------------------
def load_sessions(path):
    """Đọc JSONL -> (sessions: {id: meta}, samples_by_session: {id: [sample...]})."""
    sessions, samples = {}, collections.defaultdict(list)
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            if rec.get("type") == "session":
                sessions[rec["session_id"]] = rec
            elif rec.get("type") == "sample":
                samples[rec["session_id"]].append(rec)
    return sessions, samples


def build_windows(sessions, samples_by_session, edge_trim_seconds=EDGE_TRIM_SECONDS):
    """Replay từng phiên qua WindowBuffer -> hàng đặc trưng có nhãn.

    Trả về (DataFrame, trimmed_by_scenario): trimmed_by_scenario đếm số cửa sổ
    tấn công bị loại ở rìa phiên theo từng kịch bản (để báo cáo).
    """
    rows = []
    trimmed = collections.Counter()
    for sid, meta in sessions.items():
        label = int(meta["label"])
        samp = sorted(samples_by_session.get(sid, []), key=lambda s: s.get("ts", 0))
        if not samp:
            continue
        first_ts = float(samp[0].get("ts", 0.0))
        last_ts = float(samp[-1].get("ts", 0.0))
        buf = WindowBuffer()
        for sample in samp:
            buf.add(sample)
            if not buf.ready():
                continue
            # Cửa sổ "chốt" tại mẫu mới nhất -> dùng ts của mẫu này làm mốc.
            anchor = float(sample.get("ts", 0.0))
            if (label == 1 and edge_trim_seconds > 0
                    and (anchor < first_ts + edge_trim_seconds
                         or anchor > last_ts - edge_trim_seconds)):
                trimmed[meta["scenario"]] += 1
                continue
            feats = buf.features()
            feats.update({"label": label, "run_id": meta["run_id"],
                          "scenario": meta["scenario"], "session_id": sid})
            rows.append(feats)
    return pd.DataFrame(rows), trimmed


# ----------------------------- số liệu đánh giá ----------------------------
def compute_metrics(y_true, y_pred):
    from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return {
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "fpr": float(fpr),
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
    }


# ----------------------------- các mô hình ---------------------------------
def best_static_threshold(X_train, y_train, feature_names):
    """Chọn (đặc trưng, ngưỡng) tối đa F1 trên tập train — mốc đơn giản nhất."""
    from sklearn.metrics import f1_score
    best = None
    for j, name in enumerate(feature_names):
        col = X_train[:, j]
        candidates = np.unique(col)
        if len(candidates) > 60:
            candidates = np.quantile(col, np.linspace(0.0, 1.0, 60))
        for thr in candidates:
            pred = (col >= thr).astype(int)
            score = f1_score(y_train, pred, zero_division=0)
            if best is None or score > best["train_f1"]:
                best = {"feature": name, "index": j, "threshold": float(thr), "train_f1": float(score)}
    return best


def train_random_forest(X_train, y_train, groups_train):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.model_selection import GridSearchCV, GroupKFold
    n_groups = len(np.unique(groups_train))
    param_grid = {"n_estimators": [200, 400], "max_depth": [None, 8, 16],
                  "max_features": ["sqrt", "log2"]}
    rf = RandomForestClassifier(class_weight="balanced", random_state=42, n_jobs=1)
    if n_groups >= 2:
        splits = min(n_groups, 3)
        grid = GridSearchCV(rf, param_grid, scoring="f1", cv=GroupKFold(n_splits=splits), n_jobs=1)
        grid.fit(X_train, y_train, groups=groups_train)
        return grid.best_estimator_, {"cv_best_f1": float(grid.best_score_), "best_params": grid.best_params_}
    rf.fit(X_train, y_train)
    return rf, {"cv_best_f1": None, "best_params": "fit_without_cv (ít nhóm)"}


def train_logistic(X_train, y_train):
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    model = make_pipeline(StandardScaler(),
                          LogisticRegression(class_weight="balanced", max_iter=1000))
    model.fit(X_train, y_train)
    return model


def train_decision_tree(X_train, y_train):
    from sklearn.tree import DecisionTreeClassifier
    model = DecisionTreeClassifier(class_weight="balanced", random_state=42, max_depth=8)
    model.fit(X_train, y_train)
    return model


# ----------------------------- xuất PNG ------------------------------------
def save_confusion_png(metrics_row, title, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return False
    cm = np.array([[metrics_row["tn"], metrics_row["fp"]],
                   [metrics_row["fn"], metrics_row["tp"]]])
    fig, ax = plt.subplots(figsize=(3.4, 3.0))
    ax.imshow(cm, cmap="Blues")
    ax.set_xticks([0, 1]); ax.set_xticklabels(["Lành (0)", "Tấn công (1)"])
    ax.set_yticks([0, 1]); ax.set_yticklabels(["Lành (0)", "Tấn công (1)"])
    ax.set_xlabel("Dự đoán"); ax.set_ylabel("Thực tế"); ax.set_title(title)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha="center", va="center",
                    color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=13)
    fig.tight_layout(); fig.savefig(path, dpi=130); plt.close(fig)
    return True


# ----------------------------- main ----------------------------------------
def main(argv=None):
    import sklearn
    parser = argparse.ArgumentParser(description="Huấn luyện + đánh giá phát hiện SYN flood.")
    parser.add_argument("--data", required=True, help="File JSONL dữ liệu thô có nhãn.")
    parser.add_argument("--model-out", default="/models/synflood_rf.joblib")
    parser.add_argument("--report-dir", default="/models/synflood_eval")
    args = parser.parse_args(argv)

    sessions, samples = load_sessions(args.data)
    df, trimmed = build_windows(sessions, samples)
    if df.empty:
        print("LỖI: không dựng được cửa sổ nào từ dữ liệu. Kiểm tra lại file.", file=sys.stderr)
        return 2

    os.makedirs(args.report_dir, exist_ok=True)
    feature_names = list(FEATURE_NAMES)

    n_trimmed = int(sum(trimmed.values()))
    print("== Giảm nhiễu nhãn: bỏ %.0fs đầu + %.0fs cuối mỗi phiên TẤN CÔNG =="
          % (EDGE_TRIM_SECONDS, EDGE_TRIM_SECONDS))
    print("  Tổng cửa sổ tấn công đã loại ở rìa:", n_trimmed)
    for scen, cnt in sorted(trimmed.items()):
        print("    %-20s loại %d cửa sổ" % (scen, cnt))

    # Thống kê số cửa sổ theo nhãn / kịch bản / lượt.
    print("== Số cửa sổ dựng được ==")
    print("  Tổng:", len(df))
    print("  Theo nhãn:", dict(df["label"].value_counts().sort_index()))
    print("  Theo lượt:", dict(df["run_id"].value_counts()))
    print("  Theo kịch bản:")
    for scen, cnt in df.groupby("scenario")["label"].count().items():
        lbl = int(df[df["scenario"] == scen]["label"].iloc[0])
        print("    %-20s nhãn=%d  %d cửa sổ" % (scen, lbl, cnt))

    holdout_mask = df["run_id"] == HOLDOUT_RUN
    train_df, test_df = df[~holdout_mask], df[holdout_mask]
    if train_df.empty or test_df.empty:
        print("LỖI: cần cả lượt huấn luyện (run_1/2/3) và lượt %s." % HOLDOUT_RUN, file=sys.stderr)
        return 2

    X_train = train_df[feature_names].to_numpy(dtype=float)
    y_train = train_df["label"].to_numpy(dtype=int)
    groups_train = train_df["run_id"].to_numpy()
    X_test = test_df[feature_names].to_numpy(dtype=float)
    y_test = test_df["label"].to_numpy(dtype=int)

    results = {}

    # 1) Random Forest (mô hình chính)
    rf, rf_info = train_random_forest(X_train, y_train, groups_train)
    results["random_forest"] = compute_metrics(y_test, rf.predict(X_test))

    # 2) Ngưỡng tĩnh trên từng đặc trưng
    st = best_static_threshold(X_train, y_train, feature_names)
    st_pred = (X_test[:, st["index"]] >= st["threshold"]).astype(int)
    results["static_threshold"] = compute_metrics(y_test, st_pred)
    results["static_threshold"]["note"] = "%s >= %.3f" % (st["feature"], st["threshold"])

    # 3) Hồi quy logistic
    lr = train_logistic(X_train, y_train)
    results["logistic_regression"] = compute_metrics(y_test, lr.predict(X_test))

    # 4) Cây quyết định
    dt = train_decision_tree(X_train, y_train)
    results["decision_tree"] = compute_metrics(y_test, dt.predict(X_test))

    # ----- bảng CSV + PNG -----
    rows = []
    for name, m in results.items():
        rows.append({"model": name, "precision": round(m["precision"], 4),
                     "recall": round(m["recall"], 4), "f1": round(m["f1"], 4),
                     "fpr": round(m["fpr"], 4), "tn": m["tn"], "fp": m["fp"],
                     "fn": m["fn"], "tp": m["tp"], "note": m.get("note", "")})
    csv_path = os.path.join(args.report_dir, "synflood_model_comparison.csv")
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    png_made = []
    for name, m in results.items():
        png = os.path.join(args.report_dir, "cm_%s.png" % name)
        if save_confusion_png(m, name, png):
            png_made.append(png)

    # ----- sysctl từ dữ liệu (cho model card) -----
    sysctl_seen = [s.get("sysctl") for s in sessions.values() if s.get("sysctl")]
    sysctl = sysctl_seen[0] if sysctl_seen else {}
    sysctl_consistent = all(s == sysctl for s in sysctl_seen)

    # ----- lưu model bundle + model card -----
    import joblib
    bundle = {
        "model": rf,
        "feature_names": feature_names,
        "sklearn_version": sklearn.__version__,
        "sysctl": sysctl,
        "window_seconds": WindowBuffer().window_seconds,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "rf_info": rf_info,
        "holdout_run": HOLDOUT_RUN,
        "n_train_windows": int(len(train_df)),
        "n_holdout_windows": int(len(test_df)),
    }
    os.makedirs(os.path.dirname(args.model_out) or ".", exist_ok=True)
    joblib.dump(bundle, args.model_out)

    model_card = {k: v for k, v in bundle.items() if k != "model"}
    model_card.update({
        "sysctl_consistent_across_sessions": sysctl_consistent,
        "label_window_counts": {str(k): int(v) for k, v in df["label"].value_counts().items()},
        "scenario_window_counts": {s: int(c) for s, c in df.groupby("scenario")["label"].count().items()},
        "edge_trim_seconds": EDGE_TRIM_SECONDS,
        "attack_windows_trimmed_at_edges": {s: int(c) for s, c in trimmed.items()},
        "holdout_metrics": results,
        "static_threshold_rule": st,
    })
    with open(os.path.join(args.report_dir, "model_card.json"), "w", encoding="utf-8") as f:
        json.dump(model_card, f, ensure_ascii=False, indent=2)

    # ----- in bảng -----
    print("\n== Kết quả trên tập holdout (%s) ==" % HOLDOUT_RUN)
    print("%-22s %8s %8s %8s %8s" % ("model", "prec", "recall", "f1", "fpr"))
    for r in rows:
        print("%-22s %8.3f %8.3f %8.3f %8.3f  %s" % (
            r["model"], r["precision"], r["recall"], r["f1"], r["fpr"], r["note"]))
    if not sysctl_consistent:
        print("CẢNH BÁO: sysctl KHÁC NHAU giữa các phiên — nên thu lại với cùng cấu hình.")
    print("\nĐã lưu: %s" % args.model_out)
    print("        %s" % csv_path)
    for p in png_made:
        print("        %s" % p)
    if not png_made:
        print("        (không có matplotlib -> bỏ PNG; cài: pip install -r requirements-synflood-train.txt)")
    print("        %s" % os.path.join(args.report_dir, "model_card.json"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
