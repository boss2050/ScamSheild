"""Link reputation: safe redirect expansion + Google Safe Browsing."""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import httpx

from .config import settings
from .heuristics import SHORTENERS, host_of, registered_domain

MAX_HOPS = 5


def _is_public_host(host: str) -> bool:
    """SSRF guard: refuse anything resolving to private/loopback/link-local space."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified):
            return False
    return True


async def expand(url: str, client: httpx.AsyncClient) -> str:
    """Follow redirects manually (headers only, body never downloaded)."""
    if not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    current = url
    for _ in range(MAX_HOPS):
        host = host_of(current)
        if not host or not await asyncio.to_thread(_is_public_host, host):
            return current
        try:
            async with client.stream("GET", current, follow_redirects=False) as r:
                loc = r.headers.get("location")
                if r.status_code in (301, 302, 303, 307, 308) and loc:
                    current = urljoin(current, loc)
                    continue
        except httpx.HTTPError:
            return current
        return current
    return current


async def safe_browsing(urls: list[str], client: httpx.AsyncClient) -> set[str]:
    """Returns the subset of urls flagged by Google Safe Browsing."""
    if not settings.safe_browsing_key or not urls:
        return set()
    body = {
        "client": {"clientId": "scamshield-buddy", "clientVersion": "0.1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }
    try:
        r = await client.post(
            "https://safebrowsing.googleapis.com/v4/threatMatches:find",
            params={"key": settings.safe_browsing_key}, json=body,
        )
        r.raise_for_status()
        return {m["threat"]["url"] for m in r.json().get("matches", [])}
    except (httpx.HTTPError, ValueError, KeyError):
        return set()


async def check_links(urls: list[str]) -> tuple[list[str], set[str]]:
    """Returns (expanded_urls, flagged_urls)."""
    if not urls:
        return [], set()
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(5.0), headers={"User-Agent": "ScamShieldBuddy/0.1"}
    ) as client:
        expanded = await asyncio.gather(*(expand(u, client) for u in urls))
        to_check = list({*urls, *expanded})
        flagged = await safe_browsing(to_check, client)
    return list(expanded), flagged


def domains_of(urls: list[str]) -> list[str]:
    out: list[str] = []
    for u in urls:
        reg = registered_domain(host_of(u))
        if reg and reg not in SHORTENERS and reg not in out:
            out.append(reg)
    return out
