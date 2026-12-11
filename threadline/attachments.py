"""Static attachment analyzer: pure inspection without executing payloads.

Checks filename spoofing (RTL override, double extensions), magic-byte
mismatches, HTML/SVG smuggling, PDF scripts/actions, Office VBA macros and
external template injection, and nested risky payloads inside ZIP archives
under strict decompression bounds.
"""

from __future__ import annotations

import io
import re
import zipfile
import zlib

from .models import BAD, INFO, OK, WARN, Finding

RISKY_EXT = (
    ".exe", ".dll", ".js", ".jse", ".vbs", ".vbe", ".scr", ".bat", ".cmd",
    ".ps1", ".hta", ".iso", ".img", ".lnk", ".jar", ".msi", ".com", ".pif",
    ".wsf", ".chm",
)
MACRO_EXT = (".docm", ".xlsm", ".pptm")
HTML_EXT = (".html", ".htm", ".shtml", ".svg")
_DECOY_EXT = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".txt", ".csv", ".jpg", ".jpeg", ".png", ".gif", ".rtf",
)
_OFFICE_EXT = (".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm")

_BIDI_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

_MAX_INSPECT_BYTES = 2_000_000
_MAX_ZIP_META_ENTRIES = 10_000
_MAX_ZIP_RELS_FILES = 50
_MAX_ZIP_READ_BYTES = 5_000_000

_HTML_SMUGGLE_RE = re.compile(
    r"(?:<script\b|eval\(|atob\(|new\s{1,8}blob\(|url\.createobjecturl|"
    r"<form\b|window\.location|data:application/)",
    re.IGNORECASE,
)
_PDF_HIGH_RE = re.compile(rb"/(?:JavaScript|JS|Launch)\b")
_PDF_WARN_RE = re.compile(rb"/(?:OpenAction|AA|EmbeddedFile)\b")
_EXT_TMPL_RE = re.compile(
    r'TargetMode\s*=\s*["\']External["\'][^>]*Target\s*=\s*["\']https?://|'
    r'Target\s*=\s*["\']https?://[^"\']*["\'][^>]*TargetMode\s*=\s*["\']External["\']',
    re.IGNORECASE,
)


def _short_hash(sha256: str) -> str:
    return f"sha256 {sha256[:16]}…" if sha256 else "no hash"


def _has_double_extension(lower_name: str) -> bool:
    clean = lower_name.rstrip(" .")
    parts = clean.split(".")
    if len(parts) < 3:
        return False
    final_ext = "." + parts[-1]
    prev_ext = "." + parts[-2]
    return final_ext in (RISKY_EXT + MACRO_EXT + HTML_EXT) and prev_ext in _DECOY_EXT


def _magic_mismatch_reason(lower_name: str, data: bytes) -> str:
    if not data:
        return ""
    clean_name = lower_name.rstrip(" .")
    if not clean_name.endswith((".exe", ".dll", ".scr", ".sys", ".msi", ".com")):
        if data.startswith(b"MZ"):
            return "Windows PE/MZ executable header"
        if data.startswith(b"\x7fELF"):
            return "Linux ELF executable header"
        if data.startswith((b"#!", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")):
            return "script/binary executable header"
    if not clean_name.endswith(".lnk") and data.startswith(b"L\x00\x00\x00"):
        return "Windows shortcut (.lnk) header"
    if not clean_name.endswith(HTML_EXT):
        head = data[:512].lstrip().lower()
        if head.startswith((b"<!doctype html", b"<html", b"<script")):
            return "HTML/script payload disguised with another extension"
    return ""


def _inspect_zip(att: dict, lower_name: str, data: bytes) -> Finding | None:
    """Bounded static inspection of ZIP and OOXML containers."""
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, ValueError):
        return Finding(
            WARN, "Corrupt or unreadable archive",
            f"{att['filename']} looks like a ZIP/Office container that couldn't be opened cleanly ({_short_hash(att.get('sha256', ''))}).",
            weight=10, category="attachment",
        )

    clean_name = lower_name.rstrip(" .")
    is_ooxml = clean_name.endswith(_OFFICE_EXT)
    is_zip = clean_name.endswith(".zip") or (not is_ooxml)
    nested_risky: list[str] = []
    encrypted = False
    has_macro = False
    external_template = False
    corrupt = False
    truncated_meta = False
    total_read = 0
    rels_read = 0

    with zf:
        all_infos = zf.infolist()
        if len(all_infos) > _MAX_ZIP_META_ENTRIES:
            truncated_meta = True
            infos = all_infos[:_MAX_ZIP_META_ENTRIES]
        else:
            infos = all_infos

        for info in infos:
            entry_clean = info.filename.lower().rstrip(" .")
            entry_encrypted = bool(info.flag_bits & 0x1)
            if entry_encrypted:
                encrypted = True
            if entry_clean.endswith("vbaproject.bin"):
                has_macro = True
            if is_zip and entry_clean.endswith(RISKY_EXT + MACRO_EXT + HTML_EXT):
                nested_risky.append(info.filename)
            if (is_ooxml or entry_clean.endswith(".rels")) and entry_clean.endswith(".rels"):
                if (
                    not entry_encrypted
                    and rels_read < _MAX_ZIP_RELS_FILES
                    and info.file_size <= 512_000
                    and total_read < _MAX_ZIP_READ_BYTES
                ):
                    remaining = min(512_000, _MAX_ZIP_READ_BYTES - total_read)
                    try:
                        with zf.open(info) as member:
                            chunk = member.read(remaining)
                        rels_read += 1
                        total_read += len(chunk)
                        if _EXT_TMPL_RE.search(chunk.decode("utf-8", errors="ignore")):
                            external_template = True
                    except (zipfile.BadZipFile, zipfile.LargeZipFile, RuntimeError,
                            ValueError, zlib.error, EOFError, NotImplementedError):
                        corrupt = True

    h = _short_hash(att.get("sha256", ""))
    if has_macro:
        return Finding(
            BAD, "Office macro attachment",
            f"{att['filename']} embeds a VBA macro project (vbaProject.bin, {h}).",
            weight=25, category="attachment",
        )
    if external_template:
        return Finding(
            BAD, "External template injection",
            f"{att['filename']} fetches a remote template over HTTP/HTTPS ({h}).",
            weight=25, category="attachment",
        )
    if nested_risky:
        sample = ", ".join(nested_risky[:3])
        return Finding(
            BAD, "Risky payload inside ZIP archive",
            f"{att['filename']} contains {sample} ({h}).",
            weight=28, category="attachment",
        )
    if corrupt:
        return Finding(
            WARN, "Corrupt or unreadable archive",
            f"{att['filename']} has unreadable or corrupt compressed entries ({h}).",
            weight=10, category="attachment",
        )
    if truncated_meta:
        return Finding(
            WARN, "Oversized archive listing",
            f"{att['filename']} contains more than {_MAX_ZIP_META_ENTRIES} archive entries ({h}).",
            weight=12, category="attachment",
        )
    if encrypted:
        return Finding(
            WARN, "Password-protected archive",
            f"{att['filename']} is encrypted so its contents can't be inspected statically ({h}).",
            weight=15, category="attachment",
        )
    if is_zip:
        return Finding(
            WARN, "Archive attachment",
            f"{att['filename']} is a ZIP archive ({att.get('size', 0)} bytes, {h}).",
            weight=8, category="attachment",
        )
    return None


def _inspect_one(att: dict, data: bytes | None) -> Finding:
    filename = att.get("filename", "")
    lower_name = filename.lower()
    clean_name = lower_name.rstrip(" .")
    h = _short_hash(att.get("sha256", ""))

    if any(ch in _BIDI_CHARS for ch in filename):
        return Finding(
            BAD, "Filename spoofing",
            f"{filename!r} contains a Unicode bidirectional override character used to disguise file extensions ({h}).",
            weight=30, category="attachment",
        )

    if _has_double_extension(lower_name):
        return Finding(
            BAD, "Double-extension attachment",
            f"{filename} hides a risky file type behind an everyday extension ({h}).",
            weight=30, category="attachment",
        )

    if clean_name.endswith(RISKY_EXT):
        return Finding(
            BAD, "Executable attachment",
            f"{filename} ({att.get('size', 0)} bytes, {h}) is a directly executable file type.",
            weight=30, category="attachment",
        )

    if data:
        mismatch = _magic_mismatch_reason(clean_name, data)
        if mismatch:
            return Finding(
                BAD, "Disguised attachment",
                f"{filename} claims one type but starts with a {mismatch} ({h}).",
                weight=30, category="attachment",
            )

        if clean_name.endswith(HTML_EXT):
            snippet = data[:_MAX_INSPECT_BYTES].decode("utf-8", errors="ignore")
            if _HTML_SMUGGLE_RE.search(snippet):
                return Finding(
                    BAD, "HTML/SVG smuggling attachment",
                    f"{filename} contains active script, form, or blob payload markers ({h}).",
                    weight=25, category="attachment",
                )
            return Finding(
                WARN, "HTML attachment",
                f"{filename} is an HTML/SVG attachment commonly used for credential lures ({h}).",
                weight=12, category="attachment",
            )

        if clean_name.endswith(".pdf") or data.startswith(b"%PDF"):
            head = data[:_MAX_INSPECT_BYTES]
            if _PDF_HIGH_RE.search(head):
                return Finding(
                    BAD, "PDF with active script or launch action",
                    f"{filename} contains /JavaScript, /JS, or /Launch markers ({h}).",
                    weight=25, category="attachment",
                )
            if _PDF_WARN_RE.search(head):
                return Finding(
                    WARN, "PDF with auto-action or embedded file",
                    f"{filename} contains /OpenAction, /AA, or /EmbeddedFile triggers ({h}).",
                    weight=15, category="attachment",
                )

        if data.startswith(b"\xd0\xcf\x11\xe0"):
            chunk = data[:_MAX_INSPECT_BYTES]
            if b"_VBA_PROJECT" in chunk or b"Macros" in chunk or b"\x00V\x00B\x00A" in chunk:
                return Finding(
                    BAD, "Office macro attachment",
                    f"{filename} contains legacy Office VBA macro markers ({h}).",
                    weight=25, category="attachment",
                )

        if clean_name.endswith((".zip",) + _OFFICE_EXT) or data.startswith(b"PK\x03\x04"):
            zip_finding = _inspect_zip(att, clean_name, data)
            if zip_finding is not None:
                return zip_finding

    if clean_name.endswith(MACRO_EXT) or clean_name.endswith(".zip"):
        return Finding(
            WARN, "Risky attachment type",
            f"{filename} may carry macros or nested payloads ({h}).",
            weight=12, category="attachment",
        )

    return Finding(
        INFO, "Attachment present",
        f"{filename} ({att.get('content_type', 'unknown')}, {att.get('size', 0)} bytes).",
        category="attachment",
    )


def analyze_attachments(attachments: list[dict], blobs: list[dict] | None = None) -> list[Finding]:
    """Run static checks on all parsed email attachments."""
    if not attachments:
        return [Finding(OK, "Attachment scan", "No attachments present.", category="attachment")]

    by_key: dict[tuple[str, str], bytes] = {}
    for blob in blobs or []:
        if isinstance(blob, dict) and isinstance(blob.get("data"), (bytes, bytearray)):
            key = (str(blob.get("filename", "")), str(blob.get("sha256", "")))
            by_key[key] = bytes(blob["data"])

    findings: list[Finding] = []
    for idx, att in enumerate(attachments):
        key = (str(att.get("filename", "")), str(att.get("sha256", "")))
        data = by_key.get(key)
        if (
            data is None
            and blobs
            and idx < len(blobs)
            and isinstance(blobs[idx], dict)
            and not blobs[idx].get("filename")
            and not blobs[idx].get("sha256")
            and isinstance(blobs[idx].get("data"), (bytes, bytearray))
        ):
            data = bytes(blobs[idx]["data"])
        findings.append(_inspect_one(att, data))
    return findings
