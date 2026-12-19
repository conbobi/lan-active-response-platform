-- Seed công tắc luật phát hiện SYN flood (mặc định TẮT).
-- Idempotent: chạy lại nhiều lần an toàn (ON CONFLICT theo rule_id DO NOTHING).
-- KHÔNG đổi trạng thái nếu luật đã tồn tại (tôn trọng lựa chọn bật/tắt của admin).
INSERT INTO detection_rules (
    id, rule_id, name, description, enabled, weight, base_score, category, config,
    created_at, updated_at
) VALUES (
    'rule_ddos_syn_flood_ml',
    'ddos_syn_flood_ml',
    'DDoS SYN Flood (Random Forest)',
    'Phát hiện SYN flood trên máy có Agent bằng Random Forest trên số liệu /proc (SYN_RECV, syncookies, drop hàng đợi). Công tắc tắt mặc định; bật để Manager tạo sự cố kèm gợi ý syn_protect khi xác nhận tấn công.',
    false,
    1.0,
    85.0,
    'network',
    '{}'::json,
    CURRENT_TIMESTAMP,
    CURRENT_TIMESTAMP
)
ON CONFLICT (rule_id) DO NOTHING;
