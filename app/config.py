import os

from dotenv import load_dotenv

load_dotenv()


def _get(key: str, default: str = "") -> str:
    return os.getenv(key, default)


class Settings:
    anthropic_api_key = _get("ANTHROPIC_API_KEY")
    model = _get("CLAUDE_MODEL", "claude-sonnet-5-5")

    telegram_token = _get("TELEGRAM_BOT_TOKEN")
    telegram_secret = _get("TELEGRAM_WEBHOOK_SECRET")

    wa_token = _get("WHATSAPP_TOKEN")
    wa_phone_id = _get("WHATSAPP_PHONE_ID")
    wa_verify_token = _get("WHATSAPP_VERIFY_TOKEN")
    wa_app_secret = _get("WHATSAPP_APP_SECRET")

    safe_browsing_key = _get("SAFE_BROWSING_KEY")

    db_path = _get("DB_PATH", "scamshield.db")
    hash_salt = _get("HASH_SALT", "dev-salt")
    rate_limit_per_hour = int(_get("RATE_LIMIT_PER_HOUR", "30"))
    public_base_url = _get("PUBLIC_BASE_URL")

    max_image_bytes = 5 * 1024 * 1024


settings = Settings()
