"""Test phát hiện SYN flood (Giai đoạn 2): FSM, cửa sổ, bộ phát hiện.

Không cần Ollama, không cần DB. Dùng mô hình giả để kiểm luồng
cửa sổ -> mô hình -> FSM -> ENABLE_DEFENSE mà không phụ thuộc file model thật.
"""
from app.services.detection.behavior_evidence import technique_for
from app.services.detection.synflood.decision import DefenseState, DetectionStateMachine
from app.services.detection.synflood.detector import SynFloodDetector
from app.services.detection.synflood.window_buffer import FEATURE_NAMES, WindowBuffer


# ------------------------- FSM (port từ dự án nghiên cứu) -------------------
def test_single_spike_does_not_enable_defense():
    fsm = DetectionStateMachine(confirm_windows=2, cooldown_seconds=10)
    o1 = fsm.step(0.85, now_ts=100.0, pred_label=1)
    assert o1.state == DefenseState.SUSPECT and o1.action is None
    o2 = fsm.step(0.20, now_ts=103.0, pred_label=0)
    assert o2.state == DefenseState.NORMAL and o2.action is None


def test_sustained_attack_then_cooldown_recovery():
    fsm = DetectionStateMachine(confirm_windows=2, cooldown_seconds=10)
    fsm.step(0.80, now_ts=100.0, pred_label=1)
    o2 = fsm.step(0.85, now_ts=103.0, pred_label=1)
    assert o2.state == DefenseState.DEFENDING and o2.action == "ENABLE_DEFENSE"
    # Dao động trong dải trễ [0.40, 0.70) vẫn giữ DEFENDING.
    o3 = fsm.step(0.55, now_ts=106.0, pred_label=0)
    assert o3.state == DefenseState.DEFENDING
    fsm.step(0.10, now_ts=109.0, pred_label=0)
    o4 = fsm.step(0.10, now_ts=112.0, pred_label=0)
    assert o4.state == DefenseState.COOLDOWN and o4.action is None
    o5 = fsm.step(0.10, now_ts=123.0, pred_label=0)
    assert o5.state == DefenseState.NORMAL and o5.action == "DISABLE_DEFENSE"


def test_fail_open_max_defense_duration():
    fsm = DetectionStateMachine(max_defense_seconds=30)
    fsm.step(0.90, now_ts=0.0, pred_label=1)
    fsm.step(0.90, now_ts=3.0, pred_label=1)
    assert fsm.state == DefenseState.DEFENDING
    out = fsm.step(0.90, now_ts=35.0, pred_label=1)
    assert out.state == DefenseState.NORMAL and out.action == "DISABLE_DEFENSE"
    assert out.reason == "fail_open_max_defense_duration"


def test_low_volume_does_not_trigger():
    fsm = DetectionStateMachine(confirm_windows=2, min_attack_flows=10)
    o1 = fsm.step(0.85, now_ts=100.0, pred_label=1, total_connections=1)
    o2 = fsm.step(0.85, now_ts=101.0, pred_label=1, total_connections=1)
    assert o1.state == DefenseState.NORMAL and o2.state == DefenseState.NORMAL


# ------------------------- Cửa sổ trượt + đặc trưng ------------------------
def _sample(ts, syn_recv=0, established=0, passive=0, cookies=0, reqq=0, overflow=0, drop=0, interval=1.0):
    return {"ts": ts, "interval_s": interval, "syn_recv": syn_recv, "established": established,
            "passive_opens_delta": passive, "syncookies_sent_delta": cookies,
            "req_q_full_drop_delta": reqq, "listen_overflows_delta": overflow, "listen_drops_delta": drop}


def test_window_not_ready_with_single_sample():
    buf = WindowBuffer()
    buf.add(_sample(100.0, syn_recv=5))
    assert not buf.ready()
    buf.add(_sample(101.0, syn_recv=5))
    assert buf.ready()


def test_window_evicts_old_samples():
    buf = WindowBuffer(window_seconds=3.0)
    for i in range(6):
        buf.add(_sample(100.0 + i, syn_recv=1))
    # Cửa sổ 3s: chỉ giữ các mẫu trong [last-3, last].
    assert all(s["ts"] >= 105.0 - 3.0 for s in buf._samples)


def test_features_and_volume_match_names():
    buf = WindowBuffer()
    buf.add(_sample(100.0, syn_recv=10, established=4, passive=100, cookies=50))
    buf.add(_sample(101.0, syn_recv=200, established=4, passive=900, cookies=450))
    feats = buf.features()
    assert set(feats.keys()) == set(FEATURE_NAMES)
    assert feats["syn_recv_max"] == 200.0
    # rate = tổng delta / tổng interval (2s) => 1000/2 = 500
    assert feats["passive_opens_rate"] == 500.0
    assert feats["syncookies_sent_rate"] == 250.0
    assert buf.volume() == 100 + 900 + 50 + 450 + 200  # passive + cookies + syn_recv_max (drop=0)
    assert len(buf.feature_vector()) == len(FEATURE_NAMES)


def test_volume_counts_queue_drops_in_syn_flood_regime():
    # Flood thật khi syncookies TẮT + backlog nhỏ: SYN bị drop thẳng lúc hàng đợi
    # đầy -> syn_recv_max=0, syncookies_sent=0, passive=0, chỉ listen_drops rất lớn.
    # volume phải phản ánh độ lớn này, không được tính ra 0 (nếu không FSM bỏ qua).
    buf = WindowBuffer()
    buf.add(_sample(200.0, drop=2900))
    buf.add(_sample(201.0, drop=2900))
    assert buf.volume() == 5800.0  # = tổng listen_drops trong cửa sổ


def test_listen_drop_flood_triggers_defense():
    # Tái hiện sự cố sống (demo SYN flood cổng 80): mô hình chấm tấn công
    # (label=1, prob=0.70) nhưng khối lượng chỉ nằm ở listen_drops. Trước khi sửa
    # volume(), FSM giữ NORMAL; sau khi sửa, 2 cửa sổ liên tiếp -> ENABLE_DEFENSE.
    fsm = DetectionStateMachine(confirm_windows=2, min_attack_flows=10)
    buf = WindowBuffer()
    buf.add(_sample(300.0, drop=2900))
    buf.add(_sample(301.0, drop=2900))
    vol = int(buf.volume())
    o1 = fsm.step(0.70, now_ts=301.0, pred_label=1, total_connections=vol)
    o2 = fsm.step(0.70, now_ts=302.0, pred_label=1, total_connections=vol)
    assert o1.state == DefenseState.SUSPECT
    assert o2.action == "ENABLE_DEFENSE"
    assert o2.state == DefenseState.DEFENDING


# ------------------------- Bộ phát hiện + mô hình giả ----------------------
class _FakeModel:
    """Mô hình giả: phân loại tấn công khi syn_recv_max cao."""
    classes_ = [0, 1]

    def predict_proba(self, X):
        syn_max = X[0][0]  # cột đầu = syn_recv_max
        p = 0.95 if syn_max >= 100 else 0.05
        return [[1 - p, p]]

    def predict(self, X):
        return [1 if X[0][0] >= 100 else 0]


def test_detector_record_only_when_model_missing():
    det = SynFloodDetector(model_path="/khong/ton/tai.joblib")
    assert det.has_model is False
    assert det.disabled_reason == "model_missing"
    # Vẫn tính được đặc trưng (quan sát), nhưng classify trả 0.
    det.observe("a1", _sample(100.0, syn_recv=5))
    out = det.observe("a1", _sample(101.0, syn_recv=5))
    assert out is not None
    assert det.classify(out[0]) == (0, 0.0)


def _attack_detector():
    det = SynFloodDetector(model_path="/khong/ton/tai.joblib")
    det._model = _FakeModel()
    det._feature_names = list(FEATURE_NAMES)
    det._attack_index = 1
    return det


def test_detector_enable_defense_on_sustained_attack():
    det = _attack_detector()
    actions = []
    for i in range(4):
        s = _sample(100.0 + i, syn_recv=300, established=2, passive=5000, cookies=5000)
        observed = det.observe("victim", s)
        if observed is None:
            continue
        feats, volume, ts = observed
        label, prob = det.classify(feats)
        outcome = det.step_fsm("victim", label, prob, volume, ts)
        if outcome.action:
            actions.append(outcome.action)
    assert "ENABLE_DEFENSE" in actions  # xác nhận sau >= confirm_windows cửa sổ


def test_detector_per_agent_isolation_and_forget():
    det = _attack_detector()
    det.observe("a1", _sample(100.0, syn_recv=1))
    det.observe("a2", _sample(100.0, syn_recv=1))
    assert set(det.tracked_agents()) == {"a1", "a2"}
    det.forget("a1")
    assert det.tracked_agents() == ["a2"]


def test_benign_traffic_does_not_enable_defense():
    det = _attack_detector()
    actions = []
    for i in range(6):
        s = _sample(100.0 + i, syn_recv=3, established=20, passive=5, cookies=0)
        observed = det.observe("web", s)
        if observed is None:
            continue
        feats, volume, ts = observed
        label, prob = det.classify(feats)
        outcome = det.step_fsm("web", label, prob, volume, ts)
        if outcome.action:
            actions.append(outcome.action)
    assert "ENABLE_DEFENSE" not in actions


# ------------------------- MITRE ------------------------------------------
def test_mitre_technique_for_synflood():
    assert technique_for({"classification": "ddos_syn_flood"}) == "T1499.001"
    # Không có source_event_ids vẫn ra T1499.001 (số liệu ở RAM).
    assert technique_for({"classification": "ddos_syn_flood", "source_event_ids": []}) == "T1499.001"
