"""Trilha de auditoria JSONL com redação prévia e cadeia de hashes."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

from .detectors import SENSITIVE_KINDS
from .boundary import ORIGINS

GENESIS = "0" * 64
_EVENTS = {"input", "output", "intention", "pdf_ingest"}
_ORIGINS = {*ORIGINS, "arguments", "output_pattern"}
_KINDS = SENSITIVE_KINDS | {"UNINSPECTED_SCANNED_PDF", "url_exfiltration"}


def _metadata(obj: dict) -> dict:
    """Project known control fields only. Never persist arbitrary keys or previews."""
    safe = {}
    for field, choices in (("origin", _ORIGINS), ("kind", _KINDS),
                           ("decision", {"allow", "block", "redact"}),
                           ("status", {"baseline", "inspected", "UNINSPECTED_SCANNED_PDF"})):
        value = obj.get(field)
        if isinstance(value, str) and value in choices:
            safe[field] = value
    turn = obj.get("turn")
    if type(turn) is int and turn >= 0:
        safe["turn"] = turn
    fp = obj.get("fingerprint")
    if "kind" in safe and isinstance(fp, str) and re.fullmatch("[a-f0-9]{12}", fp):
        safe["fingerprint"] = fp
    return safe


def _sanitize(payload: dict) -> dict:
    safe = _metadata(payload)
    decision = payload.get("decision")
    if isinstance(decision, dict):
        safe["decision"] = _metadata(decision)
        findings = decision.get("findings", [])
        if isinstance(findings, list):
            safe["decision"]["findings"] = [_metadata(f) for f in findings if isinstance(f, dict)]
    tracked = payload.get("tracked", [])
    if isinstance(tracked, list) and tracked:
        safe["tracked"] = [_metadata(f) for f in tracked if isinstance(f, dict)]
    return safe


class AuditLog:
    def __init__(self, path: str | Path, tracker: Any = None) -> None:
        self.path = Path(path)
        self.tracker = tracker
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev = GENESIS
        self.seq = 0
        if self.path.exists():
            lines = [l for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines:
                last = json.loads(lines[-1])
                self.prev = last["hash"]
                self.seq = last["seq"]

    def append(self, event_type: str, payload: dict) -> dict:
        self.seq += 1
        event = {"seq": self.seq, "type": event_type if event_type in _EVENTS else "other",
                 "payload": _sanitize(payload), "prev_hash": self.prev}
        body = json.dumps(event, ensure_ascii=False, sort_keys=True)
        event["hash"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
        self.prev = event["hash"]
        return event


def _unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate field")
    return obj


def verify_text(text: str, *, expected_count=None, expected_digest=None,
                expected_events=None) -> tuple[bool, int]:
    """Verify a nonempty snapshot. Consistency alone cannot detect a valid prefix.

    Count, ordered (type, turn) pairs and final digest must come from outside
    the snapshot. An unanchored hash chain does not establish authenticity.
    """
    prev, n = GENESIS, 0
    try:
        for line in text.splitlines():
            ev = json.loads(line, object_pairs_hook=_unique_object)
            if not isinstance(ev, dict) or set(ev) != {"hash", "prev_hash", "type", "seq", "payload"}:
                return False, n
            if (type(ev["seq"]) is not int or ev["seq"] != n + 1 or ev["prev_hash"] != prev
                    or ev["type"] not in _EVENTS | {"other"} or not isinstance(ev["payload"], dict)):
                return False, n
            if expected_events is not None:
                turn = ev["payload"].get("turn")
                if (n >= len(expected_events) or type(turn) is not int
                        or expected_events[n] != (ev["type"], turn)):
                    return False, n
                if ev["type"] in {"intention", "output"}:
                    decision = ev["payload"].get("decision")
                    if not isinstance(decision, dict) or decision.get("decision") not in {"allow", "block", "redact"}:
                        return False, n
                elif ev["type"] == "input" and ev["payload"].get("origin") not in _ORIGINS:
                    return False, n
                elif ev["type"] == "pdf_ingest" and ev["payload"].get("status") not in {
                        "inspected", "UNINSPECTED_SCANNED_PDF"}:
                    return False, n
            h = ev.pop("hash")
            body = json.dumps(ev, ensure_ascii=False, sort_keys=True, allow_nan=False)
            if hashlib.sha256(body.encode("utf-8")).hexdigest() != h:
                return False, n
            prev = h
            n += 1
    except (TypeError, ValueError, RecursionError, OverflowError):
        return False, n
    valid = (n > 0 and (expected_count is None or n == expected_count)
             and (expected_events is None or n == len(expected_events))
             and (expected_digest is None or prev == expected_digest))
    return valid, n


def verify_chain(path: str | Path, *, expected_count=None, expected_digest=None,
                 expected_events=None) -> tuple[bool, int]:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except (OSError, ValueError):
        return False, 0
    return verify_text(text, expected_count=expected_count, expected_digest=expected_digest,
                       expected_events=expected_events)
