"""Combines heuristics, link reputation, community data and Claude into one verdict."""
from __future__ import annotations

from dataclasses import dataclass, field

from . import db, heuristics, llm, reputation

ORDER = {"LIKELY_OK": 0, "SUSPICIOUS": 1, "SCAM": 2}
HELPLINE = "Anti-Scam Helpline: 1800-722-6688"


@dataclass
class Result:
    verdict: str = "SUSPICIOUS"
    confidence: int = 50
    scam_type: str = ""
    red_flags: list[str] = field(default_factory=list)
    explanation: str = ""
    next_steps: list[str] = field(default_factory=list)
    score: int = 0
    degraded: bool = False  # True when Claude was unavailable


async def analyze(text: str, image: bytes | None = None, image_type: str = "image/jpeg") -> Result:
    text = (text or "").strip()
    urls = heuristics.extract_urls(text)
    score, reasons = heuristics.score(text, urls)

    expanded, flagged = await reputation.check_links(urls)
    for u in expanded:  # also score where the link really lands
        if u not in urls:
            s, r = heuristics.score("", [u])
            score = min(100, score + s)
            reasons += [x for x in r if x not in reasons]

    domains = reputation.domains_of(urls + expanded)
    fp = heuristics.fingerprint(text)

    known_domain = any(
        db.domain_hits(d) >= 2 and not heuristics.is_official(d) for d in domains
    )
    known_template = bool(fp) and db.fingerprint_hits(fp) >= 3
    hard_scam = bool(flagged) or known_domain or known_template
    if flagged:
        reasons.append("Google Safe Browsing lists this link as dangerous")
    if known_domain:
        reasons.append("This website was already confirmed as a scam by other users")
    if known_template:
        reasons.append("This exact message has been seen many times before")

    verdict_llm = await llm.judge(text, reasons, expanded, flagged, image, image_type)

    res = Result(score=score)
    if verdict_llm:
        res.verdict = verdict_llm["verdict"]
        res.confidence = verdict_llm["confidence"]
        res.scam_type = verdict_llm["scam_type"]
        res.red_flags = verdict_llm["red_flags"] or reasons[:5]
        res.explanation = verdict_llm["explanation"]
        res.next_steps = verdict_llm["next_steps"]
    else:
        res.degraded = True
        res.verdict = "SCAM" if score >= 70 else "SUSPICIOUS" if score >= 30 else "LIKELY_OK"
        res.confidence = min(90, 40 + score // 2)
        res.red_flags = reasons[:5]
        res.explanation = "Automatic check only (full analysis is temporarily unavailable)."

    # Floors: hard evidence always wins over a soft model answer.
    if hard_scam:
        res.verdict, res.confidence = "SCAM", max(res.confidence, 95)
    elif score >= 70 and ORDER[res.verdict] < ORDER["SUSPICIOUS"]:
        res.verdict = "SUSPICIOUS"

    if not res.next_steps:
        res.next_steps = default_steps(res.verdict)

    # Learn only from confident, non-official detections (limits poisoning).
    if res.verdict == "SCAM" and res.confidence >= 80:
        db.record_scam([d for d in domains if not heuristics.is_official(d)], fp)
    return res


def default_steps(verdict: str) -> list[str]:
    if verdict == "SCAM":
        return ["Do not click any link or reply.", "Do not share OTPs, passwords or card details.",
                "Block and delete the message.", HELPLINE]
    if verdict == "SUSPICIOUS":
        return ["Do not click the link yet.", "Contact the company using the number on its official website "
                "or the back of your card.", "Ask a family member to double-check."]
    return ["Still avoid sharing OTPs or passwords.", "When unsure, forward it again or call the company directly."]


def format_reply(res: Result) -> str:
    head = {
        "SCAM": "🚨 *SCAM*, do not engage",
        "SUSPICIOUS": "⚠️ *SUSPICIOUS*, be careful",
        "LIKELY_OK": "✅ *No scam signs found*",
    }[res.verdict]
    lines = [head]
    if res.scam_type and res.verdict != "LIKELY_OK":
        lines.append(f"Type: {res.scam_type}")
    if res.explanation:
        lines += ["", res.explanation]
    if res.red_flags:
        lines += ["", "*Why:*"] + [f"• {f}" for f in res.red_flags]
    lines += ["", "*What to do:*"] + [f"{i}. {s}" for i, s in enumerate(res.next_steps, 1)]
    if res.verdict == "SCAM":
        lines += ["", "Already sent money or details? Call your bank immediately, then " + HELPLINE + "."]
    lines += ["", f"_Confidence {res.confidence}%. I can be wrong. If something feels off, "
                  "verify through official channels._"]
    return "\n".join(lines)
