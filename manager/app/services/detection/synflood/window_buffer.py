"""Cửa sổ trượt 3 giây / bước 1 giây cho số liệu SYN của một Agent (trong RAM).

Agent gửi mẫu mỗi ~1 giây (NET_WINDOW_STATS). Buffer giữ các mẫu trong 3 giây
gần nhất và, mỗi khi có mẫu mới, tính một vector đặc trưng trên toàn cửa sổ để
đưa vào mô hình. Không ghi DB, không giữ bảng — chỉ số liệu tạm trong bộ nhớ.
"""

from collections import deque

# Khoảng thời gian cửa sổ (giây). Bước = khoảng giữa hai mẫu Agent (~1 giây).
WINDOW_SECONDS = 3.0

# Tên đặc trưng theo đúng thứ tự dùng cho mô hình Random Forest. Script huấn
# luyện (Giai đoạn 3) phải sinh vector theo đúng danh sách này; model card lưu
# lại để đối chiếu.
FEATURE_NAMES = (
    "syn_recv_max",
    "syn_recv_mean",
    "established_mean",
    "passive_opens_rate",
    "syncookies_sent_rate",
    "req_q_full_drop_rate",
    "listen_overflows_rate",
    "listen_drops_rate",
    "syn_to_established_ratio",
)

# Các trường delta trong mẫu và tên đặc trưng "tốc độ" (trên giây) tương ứng.
_RATE_FIELDS = {
    "passive_opens_delta": "passive_opens_rate",
    "syncookies_sent_delta": "syncookies_sent_rate",
    "req_q_full_drop_delta": "req_q_full_drop_rate",
    "listen_overflows_delta": "listen_overflows_rate",
    "listen_drops_delta": "listen_drops_rate",
}


def _mean(values):
    return (sum(values) / len(values)) if values else 0.0


class WindowBuffer:
    """Giữ các mẫu trong cửa sổ trượt và tính đặc trưng tổng hợp."""

    def __init__(self, window_seconds=WINDOW_SECONDS):
        self.window_seconds = window_seconds
        self._samples = deque()

    def add(self, sample):
        """Thêm một mẫu (dict payload NET_WINDOW_STATS). Bỏ mẫu quá cũ."""
        ts = sample.get("ts")
        if ts is None:
            return
        self._samples.append(sample)
        cutoff = ts - self.window_seconds
        while self._samples and self._samples[0].get("ts", 0) < cutoff:
            self._samples.popleft()

    def ready(self):
        """Đủ dữ liệu để chấm: cần ít nhất 2 mẫu (để có khoảng tốc độ)."""
        return len(self._samples) >= 2

    def _rates(self):
        total_interval = sum(float(s.get("interval_s", 0.0)) for s in self._samples)
        if total_interval <= 0:
            total_interval = 1.0
        rates = {}
        for field, feature in _RATE_FIELDS.items():
            total = sum(float(s.get(field, 0.0)) for s in self._samples)
            rates[feature] = total / total_interval
        return rates

    def features(self):
        """Vector đặc trưng (dict theo FEATURE_NAMES) trên toàn cửa sổ hiện tại."""
        syn_vals = [float(s.get("syn_recv", 0.0)) for s in self._samples]
        est_vals = [float(s.get("established", 0.0)) for s in self._samples]
        syn_max = max(syn_vals) if syn_vals else 0.0
        est_mean = _mean(est_vals)
        feats = {
            "syn_recv_max": syn_max,
            "syn_recv_mean": _mean(syn_vals),
            "established_mean": est_mean,
            "syn_to_established_ratio": syn_max / (est_mean + 1.0),
        }
        feats.update(self._rates())
        # Đảm bảo đủ mọi khóa trong FEATURE_NAMES (counter thiếu -> 0.0).
        return {name: float(feats.get(name, 0.0)) for name in FEATURE_NAMES}

    def volume(self):
        """Ước lượng "khối lượng SYN" của cửa sổ để lọc nhiễu lưu lượng thấp.

        Dùng cho tham số min_attack_flows của FSM. Lúc duyệt web bình thường giá
        trị này nhỏ; khi bị flood thì rất lớn.

        Gồm: SYN mới (passive_opens) + syncookies gửi + đỉnh socket SYN_RECV +
        các bộ đếm DROP hàng đợi (listen_drops/listen_overflows/req_q_full_drop).
        Phần drop là bắt buộc: khi syncookies TẮT và tcp_max_syn_backlog nhỏ, SYN
        của flood bị drop thẳng lúc hàng đợi đầy nên KHÔNG dồn ở SYN_RECV
        (syn_recv_max≈0, syncookies_sent=0); khi đó độ lớn flood chỉ hiện ở
        listen_drops. Thiếu phần này thì flood thật (listen_drops hàng nghìn/giây)
        lại bị coi là volume=0 và FSM bỏ qua dù mô hình đã chấm "tấn công".
        """
        passive = sum(float(s.get("passive_opens_delta", 0.0)) for s in self._samples)
        cookies = sum(float(s.get("syncookies_sent_delta", 0.0)) for s in self._samples)
        syn_max = max((float(s.get("syn_recv", 0.0)) for s in self._samples), default=0.0)
        drops = sum(
            float(s.get("listen_drops_delta", 0.0))
            + float(s.get("listen_overflows_delta", 0.0))
            + float(s.get("req_q_full_drop_delta", 0.0))
            for s in self._samples
        )
        return passive + cookies + syn_max + drops

    def feature_vector(self):
        """Danh sách giá trị đặc trưng theo đúng thứ tự FEATURE_NAMES."""
        feats = self.features()
        return [feats[name] for name in FEATURE_NAMES]
