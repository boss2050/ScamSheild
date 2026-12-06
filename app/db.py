"""SQLite storage. Message text is NEVER stored, only hashed fingerprints,
domains confirmed as scams, hashed usage logs and opt-in family links."""
import hashlib
import secrets
import sqlite3
import threading
import time

from .config import settings

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    ts INTEGER, channel TEXT, user_hash TEXT, verdict TEXT, score INTEGER
);
CREATE INDEX IF NOT EXISTS idx_checks_user ON checks(user_hash, ts);
CREATE TABLE IF NOT EXISTS seen_messages (msg_id TEXT PRIMARY KEY, ts INTEGER);
CREATE TABLE IF NOT EXISTS scam_domains (
    domain TEXT PRIMARY KEY, hits INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS scam_fingerprints (
    fp TEXT PRIMARY KEY, hits INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS link_codes (
    code TEXT PRIMARY KEY, channel TEXT, ward_id TEXT, expires INTEGER
);
CREATE TABLE IF NOT EXISTS links (
    channel TEXT, ward_id TEXT, guardian_id TEXT,
    PRIMARY KEY (channel, ward_id, guardian_id)
);
"""


def _c() -> sqlite3.Connection:
    global _conn
    if _conn is None:
        _conn = sqlite3.connect(settings.db_path, check_same_thread=False)
        _conn.row_factory = sqlite3.Row
    return _conn


def init() -> None:
    with _lock:
        _c().executescript(SCHEMA)
        _c().commit()


def user_hash(channel: str, user_id: str) -> str:
    raw = f"{settings.hash_salt}:{channel}:{user_id}".encode()
    return hashlib.sha256(raw).hexdigest()[:24]


def rate_limited(channel: str, user_id: str) -> bool:
    since = int(time.time()) - 3600
    with _lock:
        n = _c().execute(
            "SELECT COUNT(*) FROM checks WHERE user_hash=? AND ts>?",
            (user_hash(channel, user_id), since),
        ).fetchone()[0]
    return n >= settings.rate_limit_per_hour


def log_check(channel: str, user_id: str, verdict: str, score: int) -> None:
    with _lock:
        _c().execute(
            "INSERT INTO checks VALUES (?,?,?,?,?)",
            (int(time.time()), channel, user_hash(channel, user_id), verdict, score),
        )
        _c().commit()


def already_seen(msg_id: str) -> bool:
    """True if this webhook message id was processed before (dedupe retries)."""
    with _lock:
        cur = _c().execute(
            "INSERT OR IGNORE INTO seen_messages VALUES (?,?)", (msg_id, int(time.time()))
        )
        _c().commit()
        return cur.rowcount == 0


def record_scam(domains: list[str], fingerprint: str) -> None:
    now = int(time.time())
    with _lock:
        for d in domains:
            _c().execute(
                "INSERT INTO scam_domains VALUES (?,1,?) "
                "ON CONFLICT(domain) DO UPDATE SET hits=hits+1, last_seen=?",
                (d, now, now),
            )
        if fingerprint:
            _c().execute(
                "INSERT INTO scam_fingerprints VALUES (?,1,?) "
                "ON CONFLICT(fp) DO UPDATE SET hits=hits+1, last_seen=?",
                (fingerprint, now, now),
            )
        _c().commit()


def domain_hits(domain: str) -> int:
    with _lock:
        row = _c().execute("SELECT hits FROM scam_domains WHERE domain=?", (domain,)).fetchone()
    return row["hits"] if row else 0


def fingerprint_hits(fp: str) -> int:
    with _lock:
        row = _c().execute("SELECT hits FROM scam_fingerprints WHERE fp=?", (fp,)).fetchone()
    return row["hits"] if row else 0


# ---- Family links (opt-in, the protected person creates the code) ----------

def create_link_code(channel: str, ward_id: str) -> str:
    code = secrets.token_hex(3).upper()
    with _lock:
        _c().execute(
            "INSERT INTO link_codes VALUES (?,?,?,?)",
            (code, channel, ward_id, int(time.time()) + 3600),
        )
        _c().commit()
    return code


def redeem_link_code(channel: str, code: str, guardian_id: str) -> str | None:
    code = code.strip().upper()
    with _lock:
        row = _c().execute(
            "SELECT * FROM link_codes WHERE code=? AND channel=? AND expires>?",
            (code, channel, int(time.time())),
        ).fetchone()
        if not row or row["ward_id"] == guardian_id:
            return None
        _c().execute(
            "INSERT OR IGNORE INTO links VALUES (?,?,?)", (channel, row["ward_id"], guardian_id)
        )
        _c().execute("DELETE FROM link_codes WHERE code=?", (code,))
        _c().commit()
        return row["ward_id"]


def guardians_of(channel: str, ward_id: str) -> list[str]:
    with _lock:
        rows = _c().execute(
            "SELECT guardian_id FROM links WHERE channel=? AND ward_id=?", (channel, ward_id)
        ).fetchall()
    return [r["guardian_id"] for r in rows]


def remove_links(channel: str, user_id: str) -> None:
    with _lock:
        _c().execute(
            "DELETE FROM links WHERE channel=? AND (ward_id=? OR guardian_id=?)",
            (channel, user_id, user_id),
        )
        _c().commit()
