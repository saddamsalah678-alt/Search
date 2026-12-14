import os
from contextlib import asynccontextmanager
import httpx
from fastapi import FastAPI, Request
from WolfStatv40 import WolfStatClient, WolfStatConfig, OutputFormatter

BOT_TOKEN = os.getenv("BOT_TOKEN")
TELEGRAM_API = f"https://api.telegram.org/bot{BOT_TOKEN}"

client = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global client
    config = WolfStatConfig.from_env()
    client = WolfStatClient(config)
    yield
    await client.close()


app = FastAPI(lifespan=lifespan)


async def send_message(chat_id: int, text: str):
    async with httpx.AsyncClient(timeout=30) as http:
        await http.post(
            f"{TELEGRAM_API}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000]},
        )


@app.get("/")
async def health():
    return {"status": "ok", "service": "wolfstat-bot"}


@app.post("/webhook/{token}")
async def webhook(token: str, request: Request):
    if token != BOT_TOKEN:
        return {"ok": False}

    update = await request.json()
    message = update.get("message") or {}
    chat_id = message.get("chat", {}).get("id")
    text = (message.get("text") or "").strip()

    if not chat_id or not text:
        return {"ok": True}

    if text.startswith("/start") or text.startswith("/help"):
        await send_message(
            chat_id,
            "أرسل اسم مستخدم أو ID للفحص.\nمثال: @ahmed أو 123456789",
        )
        return {"ok": True}

    try:
        report = await client.scan(text)
        await send_message(
            chat_id,
            OutputFormatter.format_report(report, use_color=False),
        )
    except Exception as e:
        await send_message(chat_id, f"خطأ: {e}")

    return {"ok": True}
