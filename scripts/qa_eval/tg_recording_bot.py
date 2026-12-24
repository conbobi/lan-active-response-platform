"""Chạy BÊN TRONG container manager. Gọi đúng hàm xử lý thật của bot Telegram (handle_message / handle_callback)
với một bot GHI LẠI: không có gì gửi tới Telegram. Chỉ dùng cho thao tác chỉ-đọc hoặc bước 1 (không bấm Xác nhận).
Dùng: python tg_recording_bot.py '<json list of {"kind": "message"|"callback", "value": "..."}>'"""
import asyncio, json, sys, time

from app.core.database import AsyncSessionLocal as SF
from app.services.telegram import alerts

CHAT = "999000111"


class RecBot:
    def __init__(self):
        self.out = []

    async def send_message(self, chat_id, text, *, reply_markup=None, parse_mode="HTML"):
        self.out.append({"type": "message", "text": text, "chars": len(text),
                         "buttons": [[b.get("text") for b in row] for row in (reply_markup or {}).get("inline_keyboard", [])]})
        return len(self.out)

    async def answer_callback(self, cid, text="", *, show_alert=False):
        self.out.append({"type": "toast", "text": text, "alert": show_alert})

    async def send_chat_action(self, chat_id, action="typing"):
        self.out.append({"type": "chat_action", "action": action})

    async def set_my_commands(self, commands):
        pass

    def __getattr__(self, name):          # any newer bot method (edit_message…) is recorded, never sent
        async def _f(*a, **k):
            self.out.append({"type": name, "args": [str(x)[:4000] for x in a], "kwargs": {n: str(v)[:4000] for n, v in k.items()}})
            return 1
        return _f


async def main(items):
    res = []
    for it in items:
        bot = RecBot()
        t0 = time.monotonic()
        if it["kind"] == "message":
            ok = await alerts.handle_message(SF, bot, {"chat": {"id": int(CHAT)}, "message_id": 1, "text": it["value"]}, CHAT)
        else:
            ok = await alerts.handle_callback(SF, bot, {"id": "x", "data": it["value"],
                                                        "message": {"chat": {"id": int(CHAT)}, "message_id": 1}}, CHAT)
        done_at = time.monotonic()
        last, idle = -1, 0           # background work ("đang phân tích…" then the result): wait until output is stable
        while idle < 2 and time.monotonic() - t0 < 900:
            await asyncio.sleep(1.0)
            pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
            if len(bot.out) == last and not pending:
                idle += 1
            else:
                idle = 0
                done_at = time.monotonic()
            last = len(bot.out)
        res.append({"input": it["kind"] + " " + it["value"], "handled": ok,
                    "elapsed_s": round(done_at - t0, 2), "out": bot.out})
        await asyncio.sleep(1.0)
    print("@@JSON@@" + json.dumps(res, ensure_ascii=False))


asyncio.run(main(json.loads(sys.argv[1])))
