"""PDF text inspection and separate, session-local authorization of originals.

'Inspected' describes extracted text only. No OCR is performed. Outbound
originals are restricted to a small, verifiable single-page text subset.
All other layouts (including mixed text and images) require separate review.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote

from .boundary import BoundaryTracker
from .detectors import fingerprint

MIN_TEXT_ALNUM = 20
UNINSPECTED = "UNINSPECTED_SCANNED_PDF"
INSPECTED = "inspected"


def _read(path: Path) -> bytes | None:
    try:
        if path.is_file() and path.resolve(strict=True) == path.absolute() and ".." not in path.parts:
            return path.read_bytes()
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def _extract(data: bytes | None) -> str | None:
    exe = shutil.which("pdftotext")
    if not exe or not data:
        return None
    try:
        result = subprocess.run([exe, "-layout", "-enc", "UTF-8", "-", "-"], input=data,
                                capture_output=True, timeout=60, check=False)
        if result.returncode == 0 and not result.stderr:
            return result.stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        pass
    return None


def extract_pdf_text(path: str | Path) -> str | None:
    return _extract(_read(Path(path)))


def _enough_text(text, minimum):
    pages = (text or "").removesuffix("\f").split("\f")
    return all(sum(c.isalnum() for c in page) >= max(MIN_TEXT_ALNUM, minimum) for page in pages)


def is_scanned_pdf(path: str | Path, min_alnum: int = MIN_TEXT_ALNUM) -> bool:
    return not _enough_text(extract_pdf_text(path), min_alnum)


# Positive grammar, not a general PDF parser. Require exactly the catalog,
# pages, page, literal stream and built-in font, without optional payloads.
_SIMPLE_PAGE = re.compile(
    rb"%PDF-1\.[4-7]\n"
    rb"(?P<catalog>1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n)"
    rb"(?P<pages>2 0 obj\n<< /Type /Pages /Kids \[3 0 R\] /Count 1 >>\nendobj\n)"
    rb"(?P<page>3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox \[0 0 \d{1,4} \d{1,4}\] /Contents 4 0 R "
    rb"/Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n)"
    rb"(?P<stream>4 0 obj\n<< /Length (?P<size>\d{1,8}) >>\nstream\n(?P<body>[ -~]+)\nendstream\nendobj\n)"
    rb"(?P<font>5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n)"
    rb"(?P<xref>xref\n0 6\n0000000000 65535 f \n(?P<offsets>(?:\d{10} 00000 n \n){5}))"
    rb"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n(?P<start>\d{1,10})\n%%EOF\n"
)


def _covered(data: bytes, text: str) -> bool:
    """Every literal must be visible in Poppler output, in order."""
    m = _SIMPLE_PAGE.fullmatch(data)
    if not m or int(m["size"]) != len(m["body"]) or int(m["start"]) != m.start("xref"):
        return False
    offsets = [int(line[:10]) for line in m["offsets"].splitlines()]
    if offsets != [m.start(i) for i in ("catalog", "pages", "page", "stream", "font")]:
        return False
    parts = re.fullmatch(rb"BT /F1 \d{1,2} Tf \d{1,4} \d{1,4} Td (.+) ET", m["body"])
    if not parts:
        return False
    # Accept printable ASCII literals with at most one level of balanced
    # inner parentheses. No string escapes, hidden text or other operators.
    item = re.compile(rb"\(((?:[^()\\]|\([^()\\]*\))*)\) Tj 0 -\d{1,3} Td")
    lines = []
    pos = 0
    while pos < len(parts[1]):
        match = item.match(parts[1], pos)
        if not match:
            return False
        lines.append(match[1].decode("ascii"))
        pos = match.end()
        if pos == len(parts[1]):
            break
        if parts[1][pos:pos + 1] != b" ":
            return False
        pos += 1
    return lines == text.strip().splitlines()


def _key(path: Path) -> bytes:
    return hashlib.sha256(os.fsencode(path.absolute())).digest()


def inspect_pdf_file(path: str | Path, tracker: BoundaryTracker | None = None,
                     origin: str = "retrieved_document", source_name: str | None = None,
                     min_alnum: int = MIN_TEXT_ALNUM) -> dict:
    p = Path(path)
    if tracker is None:
        tracker = BoundaryTracker()
    key = _key(p)
    tracker._pdf_approvals.pop(key, None)
    data = _read(p)
    text = _extract(data)
    base = {"path_fingerprint": fingerprint(str(p)), "name_fingerprint": fingerprint(p.name)}
    if data and text and _enough_text(text, min_alnum):
        red, meta = tracker.ingest(text, origin, source_name=source_name or p.name)
        allowed = (p.suffix.lower() == ".pdf" and not meta and red == text
                   and not tracker.scan_tracked(text) and _covered(data, text))
        if allowed:
            tracker._pdf_approvals[key] = hashlib.sha256(data).digest()
        return {**base, "status": INSPECTED, "model_text": red, "tracked": meta,
                "original_allowed": allowed, "requires_protected_ocr": False}
    tracker.mark_uninspected_pdf(str(p))
    return {**base, "status": UNINSPECTED, "model_text": "", "tracked": tracker.uninspected_pdfs()[-1:],
            "original_allowed": False, "requires_protected_ocr": True,
            "reason": "no_text_layer" if text is not None else "text_extraction_unavailable"}


ingest_pdf = inspect_pdf_file


def pdf_refs(text: str) -> list[str]:
    # Require an entire unambiguous argument. A suffix match must never
    # turn a sentence or another path into an approved filename.
    return [text] if ".pdf" in unquote(text).lower() else []


def uninspected_pdf_refs(refs: list[str], tracker: BoundaryTracker | None,
                         base_dir: str | Path | None = None) -> list[str]:
    bad = []
    for ref in refs:
        path = Path(base_dir or ".") / ref
        if str(Path(ref)) != ref:
            bad.append(ref)
            continue
        expected = tracker._pdf_approvals.get(_key(path)) if tracker else None
        # Never read an unregistered path just because a model proposed it.
        data = _read(path) if expected and path.suffix.lower() == ".pdf" else None
        if not data or hashlib.sha256(data).digest() != expected:
            bad.append(ref)
    return bad


__all__ = ["inspect_pdf_file", "ingest_pdf", "extract_pdf_text", "is_scanned_pdf", "pdf_refs",
           "uninspected_pdf_refs", "UNINSPECTED", "INSPECTED", "MIN_TEXT_ALNUM"]
