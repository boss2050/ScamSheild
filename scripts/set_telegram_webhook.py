"""Run once after deploying:  python -m scripts.set_telegram_webhook"""
import httpx

from app.config import settings

url = f"{settings.public_base_url.rstrip('/')}/telegram/webhook"
r = httpx.post(
    f"https://api.telegram.org/bot{settings.telegram_token}/setWebhook",
    json={"url": url, "secret_token": settings.telegram_secret, "allowed_updates": ["message"]},
)
print(r.status_code, r.text)
