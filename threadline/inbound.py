"""Forward-to-scan email ingestion: deterministic analysis and plain reply.

The forward flow is deliberately cheap and safe: it reuses the web scanner's
parser and heuristics, but runs offline so it never calls the AI, opens a
link, or persists the raw message. Anyone can forward a suspicious email to
a dedicated address and get the same verdict the guest web scanner gives.
"""

from __future__ import annotations

import re

from .models import BAD, INFO, OK, WARN
from .report import markdown_report
from .scanner import scan
from .urlscan import defang_text

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")

_VERDICT_LABEL = {
    "MALICIOUS": "Malicious",
    "SUSPICIOUS": "Suspicious",
    "LIKELY CLEAN": "Clean",
}

_NEXT_STEP = {
    "MALICIOUS": "Do not click, reply, or send anything; report it and delete it.",
    "SUSPICIOUS": "Verify with the organization using its official app or website, "
                  "not this message.",
    "LIKELY CLEAN": "If this message was unexpected, confirm it directly with the "
                    "organization before acting.",
}

_HONESTY = ("No phishing indicators detected is not a guarantee — never send "
            "codes, passwords or payment to an unexpected request.")


def defang_contacts(text: str) -> str:
    """Defang every URL and email address in free text."""
    def _email(match: re.Match) -> str:
        local, _, domain = match.group(0).partition("@")
        return f"{local}[at]{domain.replace('.', '[.]')}"

    return _EMAIL_RE.sub(_email, defang_text(text))


def _reasons(result: dict, limit: int = 5) -> list[str]:
    findings = result.get("findings") or []
    ranked = sorted(
        (f for f in findings if f.get("severity") in (BAD, WARN)),
        key=lambda f: -int(f.get("weight") or 0),
    )
    # Aim for at least three reasons, filling from neutral findings when a
    # message has only one or two warning signs.
    if len(ranked) < 3:
        ranked += [f for f in findings if f.get("severity") in (OK, INFO)]

    reasons = []
    for finding in ranked[:limit]:
        title = str(finding.get("title") or "").strip()
        detail = str(finding.get("detail") or "").strip()
        line = f"{title}: {detail}" if detail else title
        if len(line) > 240:
            line = line[:237].rstrip() + "..."
        reasons.append(defang_contacts(line))
    return reasons


def render_reply(result: dict) -> str:
    """A short plain-text reply suitable for returning to the forwarder."""
    verdict = str(result.get("verdict") or "LIKELY CLEAN")
    label = _VERDICT_LABEL.get(verdict, "Unclear")
    score = result.get("score", 0)
    case_id = result.get("case_id", "")
    reasons = _reasons(result)
    next_step = _NEXT_STEP.get(verdict, _NEXT_STEP["LIKELY CLEAN"])

    header = f"CatPhish scan result: {label} (risk {score}/100"
    if case_id:
        header += f", case #{case_id}"
    header += ")"

    lines = [header, ""]
    if reasons:
        lines.append("Top reasons:")
        lines += [f"- {reason}" for reason in reasons]
        lines.append("")
    lines.append(f"What to do next: {next_step}")
    lines.append("")
    lines.append(_HONESTY)
    return defang_contacts("\n".join(lines))


def analyze_raw_email(raw: bytes, *, source_hint: str | None = None) -> dict:
    """Scan a raw RFC 822 message exactly like the API, but offline.

    Returns the same case structure as ``/api/scan`` plus a plain-text
    ``reply`` and the ``reasons`` that reply is built from. The raw body is
    only held in memory; this function does not write to the database.
    """
    if isinstance(raw, str):
        raw = raw.encode("utf-8", errors="replace")

    case = scan(raw, offline=True)
    result = case.to_dict()
    result["report_markdown"] = markdown_report(case)
    result["source_hint"] = source_hint or ""
    result["reasons"] = _reasons(result)
    result["reply"] = render_reply(result)
    return result
