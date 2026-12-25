#!/usr/bin/env bash
# Gỡ token của một Agent khỏi NETWORK_AGENT_TOKENS trong .env — không in giá trị token nào ra màn hình.
#   scripts/standby/go_token_agent.sh                 # liệt kê TÊN các Agent đang có token
#   scripts/standby/go_token_agent.sh <agent_id>      # gỡ token của Agent đó (có bản sao lưu .env)
# Sau khi gỡ: khởi động lại Manager để có hiệu lực (docker compose up -d manager).
set -euo pipefail
cd "$(dirname "$0")/../.."
ENV_FILE="${ENV_FILE:-.env}"
python3 - "$ENV_FILE" "${1:-}" <<'PY'
import json, os, shutil, sys, time
path, agent = sys.argv[1], sys.argv[2]
lines = open(path, encoding="utf-8").read().splitlines()
idx = next((i for i, l in enumerate(lines) if l.startswith("NETWORK_AGENT_TOKENS=")), None)
if idx is None:
    sys.exit("Không thấy NETWORK_AGENT_TOKENS trong " + path)
raw = lines[idx].split("=", 1)[1].strip()
quote = raw[:1] if raw[:1] in "'\"" and raw[-1:] == raw[:1] else ""
tokens = json.loads(raw[1:-1] if quote else raw or "{}")
if not agent:
    print("Agent đang có token:", ", ".join(sorted(tokens)) or "(không có)")
    sys.exit(0)
if agent not in tokens:
    sys.exit(f"Không có token nào của '{agent}'. Đang có: {', '.join(sorted(tokens)) or '(không có)'}")
backup = f"{path}.truoc-go-token.{time.strftime('%Y%m%d-%H%M%S')}"
shutil.copy2(path, backup); os.chmod(backup, 0o600)
del tokens[agent]
lines[idx] = "NETWORK_AGENT_TOKENS=" + quote + json.dumps(tokens, separators=(",", ":")) + quote
open(path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
os.chmod(path, 0o600)
print(f"Đã gỡ token của '{agent}'. Còn lại: {', '.join(sorted(tokens)) or '(không có)'}. Bản sao lưu: {backup}")
PY
