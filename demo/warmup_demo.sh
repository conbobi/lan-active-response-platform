#!/usr/bin/env bash
# Warm-up hỏi–đáp AI Risk Analyst trước buổi bảo vệ — chạy 1 lệnh, ngồi chờ.
#
#   bash demo/warmup_demo.sh
#
# Nó ghim model trong Ollama (keep_alive dài) + chạy trước bộ câu hỏi demo cho 4 kịch bản
# (quét cổng, brute-force, DDoS SYN, web RCE→reverse shell) qua đúng pipeline AI Risk Analyst
# mà giao diện gọi, để câu trả lời được kiểm chứng + lưu cache. Lúc demo hỏi lại trên cùng
# incident sẽ trả tức thì.
#
# Mặc định giữ model 2 giờ. Đổi bằng:  WARMUP_KEEP_ALIVE=4h bash demo/warmup_demo.sh
# CHẠY NGAY TRƯỚC khi bảo vệ: cache Q&A hết hạn sau QA_CACHE_TTL_DAYS (mặc định 7 ngày),
# còn model chỉ được ghim trong RAM đúng khoảng keep_alive kể từ lúc chạy.
set -euo pipefail

cd "$(dirname "$0")/.."                      # về thư mục gốc dự án (có docker-compose.yml)
export WARMUP_KEEP_ALIVE="${WARMUP_KEEP_ALIVE:-2h}"

echo "==================================================================="
echo " WARM-UP HỎI–ĐÁP AI RISK ANALYST  (keep_alive=${WARMUP_KEEP_ALIVE})"
echo " Lưu ý: trên CPU, câu nào phải gọi model có thể mất vài phút — cứ chờ."
echo "==================================================================="

if ! docker compose ps manager --format '{{.Status}}' 2>/dev/null | grep -qi 'up'; then
  echo "LỖI: container 'manager' chưa chạy. Chạy: docker compose up -d" >&2
  exit 1
fi

# Truyền driver python qua stdin để chạy bên trong container (không cần copy file vào image).
docker compose exec -T -e WARMUP_KEEP_ALIVE="${WARMUP_KEEP_ALIVE}" manager python - < demo/warmup_qa.py

echo
echo "Xong warm-up. Khi demo, hãy hỏi đúng các câu được đánh dấu 'AN TOÀN (tức thì)' ở trên,"
echo "và hỏi trên ĐÚNG incident mà warm-up đã chọn cho mỗi kịch bản."
