"""ScamShield Buddy: FastAPI webhooks for Telegram and WhatsApp."""
from __future__ import annotations

import hashlib
import hmac
import logging
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request, Response

from . import analyzer, db, messaging
from .config import settings

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("scamshield")


@asynccontextmanager
async def lifespan(_: FastAPI):
    db.init()
    yield


app = FastAPI(title="ScamShield Buddy", lifespan=lifespan)

HELP = (
    "👋 *ScamShield Buddy*\n\n"
    "Forward or paste any suspicious message, link, or screenshot and I'll tell you if it looks like a scam.\n\n"
    "*Family protection (optional):*\n"
    "• Send `link` to get a code for a family member to join as your guardian.\n"
    "• A guardian sends `guard CODE`. They'll be alerted when a scam is caught on your chat "
    "(they never see your messages).\n"
    "• Send `unlink` to remove all connections.\n\n"
    f"Scam emergency? {analyzer.HELPLINE}"
)
COMMANDS = {"start", "help", "link", "guard", "unlink"}


async def handle(channel: str, user_id: str, text: str, image: tuple[bytes, str] | None = None) -> None:
    text = (text or "").strip()
    words = text.lstrip("/").split()
    first = words[0].lower().split("@")[0] if words else ""

    if first in COMMANDS and len(text) < 40 and not image:
        return await handle_command(channel, user_id, first, words[1:])

    if not text and not image:
        return await messaging.send(
            channel, user_id,
            "I can check text, links and screenshots. Voice notes and files aren't supported yet, "
            "so please type or paste what they said.",
        )
    if db.rate_limited(channel, user_id):
        return await messaging.send(channel, user_id, "You've reached the hourly limit. Please try again later.")

    await messaging.send(channel, user_id, "🔎 Checking, one moment…")
    img, img_type = image if image else (None, "image/jpeg")
    res = await analyzer.analyze(text, img, img_type)
    db.log_check(channel, user_id, res.verdict, res.score)
    await messaging.send(channel, user_id, analyzer.format_reply(res))

    if res.verdict == "SCAM":
        label = res.scam_type or "a likely scam"
        for g in db.guardians_of(channel, user_id):
            await messaging.send(
                channel, g,
                f"🚨 Family alert: someone you protect just received {label}. "
                "I've told them not to engage. Consider checking in with them.",
            )


async def handle_command(channel: str, user_id: str, cmd: str, args: list[str]) -> None:
    if cmd in {"start", "help"}:
        msg = HELP
    elif cmd == "link":
        code = db.create_link_code(channel, user_id)
        msg = (f"Your guardian code is *{code}* (valid 1 hour).\n"
               f"Ask your family member to message me: `guard {code}`")
    elif cmd == "guard":
        ward = db.redeem_link_code(channel, args[0], user_id) if args else None
        if ward:
            msg = "✅ You're now a guardian. You'll get an alert when a scam is caught."
            await messaging.send(channel, ward, "✅ A family member is now your guardian. Send `unlink` anytime to remove them.")
        else:
            msg = "That code is invalid or expired."
    else:
        db.remove_links(channel, user_id)
        msg = "All family connections removed."
    await messaging.send(channel, user_id, msg)


@app.get("/health")
async def health():
    return {"ok": True}


# ----------------------------- Telegram -------------------------------------

@app.post("/telegram/webhook")
async def telegram_webhook(request: Request, bg: BackgroundTasks):
    token = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not settings.telegram_secret or not hmac.compare_digest(token, settings.telegram_secret):
        raise HTTPException(403)
    update = await request.json()
    if update.get("update_id") is not None and db.already_seen(f"tg:{update['update_id']}"):
        return {"ok": True}
    msg = update.get("message") or {}
    if msg:
        bg.add_task(process_telegram, msg)
    return {"ok": True}


async def process_telegram(msg: dict) -> None:
    try:
        chat_id = str(msg["chat"]["id"])
        text = msg.get("text") or msg.get("caption") or ""
        image = None
        if msg.get("photo"):
            image = await messaging.tg_download_photo(msg["photo"][-1]["file_id"])
        await handle("telegram", chat_id, text, image)
    except Exception:
        log.exception("telegram processing failed")


# ----------------------------- WhatsApp -------------------------------------

@app.get("/whatsapp/webhook")
async def whatsapp_verify(request: Request):
    q = request.query_params
    if q.get("hub.mode") == "subscribe" and hmac.compare_digest(
        q.get("hub.verify_token", ""), settings.wa_verify_token
    ):
        return Response(content=q.get("hub.challenge", ""), media_type="text/plain")
    raise HTTPException(403)


@app.post("/whatsapp/webhook")
async def whatsapp_webhook(request: Request, bg: BackgroundTasks):
    raw = await request.body()
    if settings.wa_app_secret:
        sig = request.headers.get("X-Hub-Signature-256", "")
        expected = "sha256=" + hmac.new(settings.wa_app_secret.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            raise HTTPException(403)
    payload = await request.json()
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            for m in change.get("value", {}).get("messages", []):
                if db.already_seen(f"wa:{m.get('id')}"):
                    continue
                bg.add_task(process_whatsapp, m)
    return {"ok": True}


async def process_whatsapp(m: dict) -> None:
    try:
        sender = m["from"]
        kind = m.get("type")
        text, image = "", None
        if kind == "text":
            text = m["text"]["body"]
        elif kind == "image":
            text = m["image"].get("caption", "")
            image = await messaging.wa_download_media(m["image"]["id"])
        elif kind in {"audio", "voice", "video", "document", "sticker"}:
            text = ""
        await handle("whatsapp", sender, text, image)
    except Exception:
        log.exception("whatsapp processing failed")
