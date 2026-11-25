"""Shared data structures for a Threadline case."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict


# Severity levels used everywhere (findings, chain nodes, verdict).
BAD = "bad"      # confirmed-malicious indicator
WARN = "warn"    # suspicious indicator
OK = "ok"        # verified clean / passed check
INFO = "info"    # neutral context, no score impact


@dataclass
class Finding:
    severity: str          # bad | warn | ok | info
    title: str
    detail: str
    weight: int = 0        # contribution to the malice score
    category: str = ""     # auth | domain | url | reputation | content | attachment


@dataclass
class ChainNode:
    label: str             # e.g. "Sender"
    sub: str               # short mono caption, e.g. "spoofed"
    severity: str          # bad | warn | ok | info


@dataclass
class UrlInfo:
    url: str
    domain: str
    defanged: str
    flags: list[str] = field(default_factory=list)


@dataclass
class Case:
    case_id: str
    verdict: str           # MALICIOUS | SUSPICIOUS | LIKELY CLEAN
    confidence: str        # HIGH | MEDIUM | LOW
    score: int
    headers: dict
    auth: dict             # spf/dkim/dmarc results + sender ip
    urls: list[UrlInfo]
    findings: list[Finding]
    chain: list[ChainNode]
    body_preview: str
    attachments: list[dict]
    kind: str = "email"                                  # email | sms
    language: str = "en"                                 # a code from content.LANGUAGES, or "unknown"
    highlights: list[str] = field(default_factory=list)  # substrings of the body worth marking
    recommendations: list[str] = field(default_factory=list)  # what the recipient should do now

    def to_dict(self) -> dict:
        return asdict(self)


_CASE_KEYS = ["case_id", "verdict", "confidence", "score", "headers", "auth",
              "urls", "findings", "chain", "body_preview", "attachments"]


def _dict_list(data: dict, key: str) -> list:
    items = data[key]
    if type(items) is not list:
        raise ValueError("case['" + key + "'] must be a list, got " + type(items).__name__)
    for item in items:
        if type(item) is not dict:
            raise ValueError("every item in case['" + key + "'] must be a dict")
    return items


def case_from_dict(data: dict) -> Case:
    """Rebuild a Case from Case.to_dict() output.

    Needed when a case comes back from the browser (the AI retry), so the
    report can be regenerated with the new score instead of keeping the old
    one. Only the Case's own fields are read: the page adds extras such as
    the report text and sandbox cards, and those are ignored.
    """
    if type(data) is not dict:
        raise ValueError("case must be a dict, got " + type(data).__name__)
    for key in _CASE_KEYS:
        if key not in data:
            raise ValueError("case is missing '" + key + "'")
    if type(data["score"]) is not int:
        raise ValueError("case['score'] must be an int")
    if type(data["headers"]) is not dict or type(data["auth"]) is not dict:
        raise ValueError("case['headers'] and case['auth'] must be dicts")

    urls = []
    for item in _dict_list(data, "urls"):
        urls.append(UrlInfo(url=str(item.get("url", "")),
                            domain=str(item.get("domain", "")),
                            defanged=str(item.get("defanged", "")),
                            flags=list(item.get("flags") or [])))
    findings = []
    for item in _dict_list(data, "findings"):
        weight = item.get("weight", 0)
        if type(weight) is not int:
            raise ValueError("a finding's weight must be an int")
        findings.append(Finding(severity=str(item.get("severity", "")),
                                title=str(item.get("title", "")),
                                detail=str(item.get("detail", "")),
                                weight=weight,
                                category=str(item.get("category", ""))))
    chain = []
    for item in _dict_list(data, "chain"):
        chain.append(ChainNode(label=str(item.get("label", "")),
                               sub=str(item.get("sub", "")),
                               severity=str(item.get("severity", ""))))

    return Case(case_id=str(data["case_id"]),
                verdict=str(data["verdict"]),
                confidence=str(data["confidence"]),
                score=data["score"],
                headers=data["headers"],
                auth=data["auth"],
                urls=urls,
                findings=findings,
                chain=chain,
                body_preview=str(data["body_preview"]),
                attachments=_dict_list(data, "attachments"),
                kind=str(data.get("kind", "email")),
                language=str(data.get("language", "en")),
                highlights=list(data.get("highlights") or []),
                recommendations=list(data.get("recommendations") or []))


def case_id_for(raw: bytes) -> str:
    """Stable 4-digit case number derived from the message content."""
    digest = hashlib.sha256(raw).hexdigest()
    return f"{int(digest[:8], 16) % 10000:04d}"
