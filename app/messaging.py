"""Thin Telegram + WhatsApp Cloud API clients."""
from __future__ import annotations

import logging

import httpx

from .config import settings

log = logging.getLogger(__name__)
WA_API = "https://graph.facebook.com/v21.0"


async def send(channel: str, to: str, text: str) -> None:
    try:
        if channel == "telegram":
            await _tg_send(to, text)
        elif channel == "whatsapp":
            await _wa_send(to, text)
    except httpx.HTTPError:
        log.exception("send failed on %s", channel)


async def _tg_send(chat_id: str, text: str) -> None:
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.post(
            f"https://api.telegram.org/bot{settings.telegram_token}/sendMessage",
            json={"chat_id": chat_id, "text": text[:4000], "parse_mode": "Markdown",
                  "disable_web_page_preview": True},
        )
        if r.status_code == 400:  # Markdown parse problem: resend as plain text
            await c.post(
                f"https://api.telegram.org/bot{settings.telegram_token}/sendMessage",
                json={"chat_id": chat_id, "text": text[:4000].replace("*", "").replace("_", "")},
            )


async def _wa_send(to: str, text: str) -> None:
    async with httpx.AsyncClient(timeout=15) as c:
        await c.post(
            f"{WA_API}/{settings.wa_phone_id}/messages",
            headers={"Authorization": f"Bearer {settings.wa_token}"},
            json={"messaging_product": "whatsapp", "to": to, "type": "text",
                  "text": {"body": text[:4000], "preview_url": False}},
        )


async def tg_download_photo(file_id: str) -> tuple[bytes, str] | None:
    async with httpx.AsyncClient(timeout=20) as c:
        r = await c.get(f"https://api.telegram.org/bot{settings.telegram_token}/getFile",
                        params={"file_id": file_id})
        path = r.json().get("result", {}).get("file_path")
        if not path:
            return None
        f = await c.get(f"https://api.telegram.org/file/bot{settings.telegram_token}/{path}")
        if f.status_code != 200 or len(f.content) > settings.max_image_bytes:
            return None
        return f.content, "image/jpeg"


async def wa_download_media(media_id: str) -> tuple[bytes, str] | None:
    headers = {"Authorization": f"Bearer {settings.wa_token}"}
    async with httpx.AsyncClient(timeout=20) as c:
        meta = await c.get(f"{WA_API}/{media_id}", headers=headers)
        info = meta.json()
        url, mime = info.get("url"), info.get("mime_type", "image/jpeg")
        if not url or mime not in {"image/jpeg", "image/png", "image/webp", "image/gif"}:
            return None
        f = await c.get(url, headers=headers)
        if f.status_code != 200 or len(f.content) > settings.max_image_bytes:
            return None
        return f.content, mime
