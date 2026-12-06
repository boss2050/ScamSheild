# ScamShield Buddy

Forward a suspicious message, link or screenshot to a WhatsApp/Telegram bot and get a verdict
(SCAM / SUSPICIOUS / no signs found), the red flags, and what to do next.

## How it works
1. `heuristics.py`: offline signals (urgency, OTP requests, look-alike domains, shorteners, etc.)
2. `reputation.py`: SSRF-safe redirect expansion + Google Safe Browsing
3. `db.py`: community memory of confirmed scam domains and message templates (no message text stored)
4. `llm.py`: Claude judges the message (and screenshots), treating content as untrusted
5. `analyzer.py`: merges everything; hard evidence always overrides a soft model answer
6. `main.py`: Telegram + WhatsApp Cloud API webhooks, plus the opt-in family "guardian" alerts

## Run locally
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # fill in keys
pytest                       # heuristics tests
uvicorn app.main:app --reload --port 8000
ngrok http 8000              # or any HTTPS tunnel; set PUBLIC_BASE_URL to it
python -m scripts.set_telegram_webhook
```

## WhatsApp
In the Meta developer console, add the WhatsApp product, then set the webhook to
`https://YOUR_URL/whatsapp/webhook` with your `WHATSAPP_VERIFY_TOKEN`, and subscribe to `messages`.
Check Meta's business messaging policies and per-conversation pricing before launch.

## Deploy
`docker build -t scamshield . && docker run -p 8000:8000 --env-file .env -v $PWD/data:/data -e DB_PATH=/data/scamshield.db scamshield`

## Privacy and safety notes
- Message text is never saved. Only hashed user ids, hashed message templates and confirmed scam domains.
- Family links store raw chat ids (needed to send alerts), are created by the protected person, and can be removed with `unlink`.
- Guardians get only a scam-type alert, never message content.
- Add a privacy notice and consent text before public launch (PDPA applies in Singapore).
- Link expansion only reads headers and blocks private IP ranges; for production, run it from an isolated egress network
  to fully close DNS-rebinding gaps.
- The model can be wrong. Replies always carry a confidence note and official-channel advice.

## Next steps worth building
Voice-note transcription, Chinese/Malay/Tamil-tuned replies, a "report to authorities" flow, per-guardian weekly summaries,
Postgres instead of SQLite for scale, and a B2B API endpoint for banks and telcos.
