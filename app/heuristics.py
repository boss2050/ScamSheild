"""Fast, offline scam signals. Produces a 0-100 risk score plus plain reasons."""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urlparse

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy",
    "shorturl.at", "ow.ly", "buff.ly", "s.id", "t.ly", "rebrand.ly", "tiny.cc",
}
SUSPICIOUS_TLDS = {
    "xyz", "top", "club", "vip", "shop", "online", "site", "click", "icu", "cc",
    "link", "info", "buzz", "cyou", "sbs", "rest", "live", "work", "loan",
}
TWO_LEVEL_SUFFIXES = {
    "com.sg", "gov.sg", "edu.sg", "org.sg", "net.sg", "per.sg",
    "co.uk", "com.my", "com.au", "co.in", "com.cn",
}

# Brand keyword -> domains that are genuinely theirs.
BRANDS: dict[str, set[str]] = {
    "dbs": {"dbs.com", "dbs.com.sg", "posb.com.sg"},
    "posb": {"posb.com.sg", "dbs.com.sg"},
    "ocbc": {"ocbc.com", "ocbc.com.sg"},
    "uob": {"uob.com.sg", "uob.com"},
    "maybank": {"maybank.com", "maybank.com.sg", "maybank2u.com.my"},
    "citibank": {"citibank.com", "citibank.com.sg", "citi.com"},
    "singpass": {"singpass.gov.sg"},
    "singpost": {"singpost.com"},
    "iras": {"iras.gov.sg"},
    "cpf": {"cpf.gov.sg"},
    "grab": {"grab.com"},
    "shopee": {"shopee.sg", "shopee.com"},
    "lazada": {"lazada.sg", "lazada.com"},
    "netflix": {"netflix.com"},
    "paypal": {"paypal.com"},
    "apple": {"apple.com", "icloud.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com"},
    "google": {"google.com", "google.com.sg"},
}
OFFICIAL_EXTRA = {"wa.me", "whatsapp.com", "telegram.org", "t.me", "police.gov.sg"}

URL_RE = re.compile(
    r"(?i)\b((?:https?://|www\.)[^\s<>\"']+"
    r"|(?:[a-z0-9-]+\.)+(?:com|net|org|sg|xyz|top|info|club|vip|shop|online|site|"
    r"link|cc|ly|me|co|io|app|click|icu|cn|ru|buzz)(?:/[^\s<>\"']*)?)"
)

# (regex, weight, plain-English reason) - each rule counts once.
TEXT_RULES: list[tuple[re.Pattern, int, str]] = [
    (re.compile(r"(?i)\b(within 24 hours|immediately|urgent|last warning|final notice|"
                r"act now|account (?:will be )?(?:suspended|blocked|closed|locked)|expires? (?:today|soon))\b"),
     12, "Creates urgency or pressure to act fast"),
    (re.compile(r"(?i)\b(arrest|warrant|legal action|court|police|investigation|"
                r"money laundering|frozen|prosecut)"),
     15, "Threatens legal trouble or arrest"),
    (re.compile(r"(?i)\b(otp|one[- ]time (?:pin|password|code)|password|\bpin\b|cvv|nric|"
                r"card number|login details|verify your account|singpass|internet banking)"),
     20, "Asks for or points you to sensitive login/ID details"),
    (re.compile(r"(?i)(gift ?cards?|itunes card|google play card|bitcoin|usdt|crypto|"
                r"western union|safe account|transfer (?:the )?(?:money|funds)|paynow to)"),
     20, "Asks for hard-to-reverse payment (gift cards, crypto, transfers)"),
    (re.compile(r"(?i)(guaranteed (?:returns?|profit)|risk[- ]free|double your|"
                r"\d+\s?% (?:daily|weekly|per day)|passive income|earn \$?\d+\s?(?:per|a|/)\s?(?:day|hour)|"
                r"work from home|part[- ]time job|like and subscribe|commission per task)"),
     15, "Promises unrealistic money (job, investment or 'task' scam pattern)"),
    (re.compile(r"(?i)(hi (?:mum|mom|dad)|new number|lost my phone|changed my number|"
                r"this is my new)"),
     20, "Looks like a family-impersonation message ('Hi Mum, new number')"),
    (re.compile(r"(?i)(you(?:'ve| have) won|lucky draw|claim your (?:prize|reward)|congratulations)"),
     15, "Claims you won something you never entered"),
    (re.compile(r"(?i)(parcel|package|delivery|undelivered|customs fee|redelivery|unpaid postage)"),
     8, "Mentions a parcel/delivery (common phishing pretext)"),
    (re.compile(r"(?i)(do not tell|don't tell|keep this confidential|do not hang up|stay on the line)"),
     18, "Asks you to keep it secret or stay on the line"),
]
AUTHORITY_RE = re.compile(
    r"(?i)\b(police|spf|mas|ica|iras|cpf|moh|mom|customs|bank|dbs|ocbc|uob|singpost|"
    r"singpass|court|prosecutor|immigration)\b"
)


def extract_urls(text: str) -> list[str]:
    seen: list[str] = []
    for m in URL_RE.finditer(text or ""):
        u = m.group(1).rstrip(".,;:!?)]}>\"'")
        if u and u not in seen:
            seen.append(u)
    return seen[:5]


def host_of(url: str) -> str:
    if not re.match(r"(?i)^https?://", url):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def is_official(host: str) -> bool:
    if host == "gov.sg" or host.endswith(".gov.sg"):
        return True
    pool = set(OFFICIAL_EXTRA)
    for domains in BRANDS.values():
        pool |= domains
    return any(host == d or host.endswith("." + d) for d in pool)


def url_signals(url: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    host = host_of(url)
    if not host:
        return out
    reg = registered_domain(host)
    tld = host.rsplit(".", 1)[-1]
    official = is_official(host)

    if reg in SHORTENERS or host in SHORTENERS:
        out.append((10, f"Link is shortened ({reg}), so the real destination is hidden"))
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        out.append((25, "Link goes to a raw IP address instead of a real website"))
    if "xn--" in host:
        out.append((25, "Link uses look-alike (punycode) characters"))
    if "@" in url.split("?")[0].split("//")[-1].split("/")[0]:
        out.append((20, "Link hides its real destination using '@'"))
    if not official:
        if tld in SUSPICIOUS_TLDS:
            out.append((12, f"Link ends in '.{tld}', which is common in scam sites"))
        if host.count("-") >= 3:
            out.append((10, "Link domain has many hyphens, typical of throwaway sites"))
        if len(host.split(".")) >= 5:
            out.append((10, "Link has an unusually long chain of subdomains"))
        for brand in BRANDS:
            if brand in host:
                out.append((35, f"Link imitates '{brand}' but is not their real website"))
                break
    if url.lower().startswith("http://"):
        out.append((5, "Link is not encrypted (http, not https)"))
    return out


def score(text: str, urls: list[str]) -> tuple[int, list[str]]:
    total = 0
    reasons: list[str] = []
    for rx, weight, reason in TEXT_RULES:
        if rx.search(text or ""):
            total += weight
            reasons.append(reason)

    unofficial_urls = [u for u in urls if not is_official(host_of(u))]
    if unofficial_urls and AUTHORITY_RE.search(text or ""):
        total += 20
        reasons.append("Claims to be an authority/bank but links to an unofficial site")

    seen_msgs: set[str] = set()
    for u in urls:
        for weight, msg in url_signals(u):
            if msg not in seen_msgs:
                seen_msgs.add(msg)
                total += weight
                reasons.append(msg)
    return min(total, 100), reasons


def fingerprint(text: str) -> str:
    """Hash of the message *template*: digits and URLs are masked so that
    variants of the same scam text collide."""
    t = (text or "").lower()
    t = re.sub(r"(?i)(?:https?://|www\.)\S+", "<url>", t)
    t = re.sub(r"\d", "#", t)
    t = re.sub(r"\s+", " ", t).strip()
    if len(t) < 25:
        return ""
    return hashlib.sha256(t.encode()).hexdigest()[:16]
