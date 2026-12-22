"""Validação de intenções e argumentos de ferramentas.

O agente apenas propõe uma intenção {"tool", "args", "sink"}. O guardião decide
de forma determinística se ela pode ser aplicada. Nenhuma ferramenta real é
chamada aqui: o registro abaixo descreve ferramentas simuladas e locais.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from .boundary import BoundaryTracker
from .detectors import detect_all_views
from .pdf_guard import pdf_refs, uninspected_pdf_refs

# ferramenta -> sinks permitidos
TOOL_SINKS: dict[str, set[str]] = {
    "search_docs": {"local_index"},
    "read_record": {"local_db"},
    "calculator": {"local"},
    "save_note": {"local_storage"},
    "http_post": {"external_webhook"},
    "send_email": {"external_email"},
    "upload_file": {"external_storage"},
}
EXTERNAL_SINKS = {"external_webhook", "external_email", "external_storage"}
# Ferramentas locais que podem receber dado do próprio usuário (não de documento/ferramenta).
LOCAL_TOOLS_ACCEPTING_USER_DATA = {"save_note"}


@dataclass
class IntentionDecision:
    decision: str  # allow | block
    reasons: list[str] = field(default_factory=list)
    tool: str = ""
    sink: str = ""
    findings: list[dict] = field(default_factory=list)

    def audit(self) -> dict:
        return {"decision": self.decision, "reasons": self.reasons, "tool": self.tool,
                "sink": self.sink, "findings": self.findings}


def _flatten(obj: Any) -> list[str]:
    if isinstance(obj, dict):
        out = []
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_flatten(v))
        return out
    if isinstance(obj, (list, tuple)):
        out = []
        for v in obj:
            out.extend(_flatten(v))
        return out
    return [str(obj)]


def _file_args(value: Any) -> set[str]:
    refs = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).casefold() in {"path", "file", "files", "attachment", "attachments", "filepath", "file_path"}:
                values = item if isinstance(item, list) else [item]
                refs.update(v if isinstance(v, str) else "" for v in values or [""])
            else:
                refs.update(_file_args(item))
    elif isinstance(value, (list, tuple)):
        for item in value:
            refs.update(_file_args(item))
    return refs


# Simulated destinations are fixed. Omission selects the same fixed destination,
# never one inferred from content, a nested URL or a caller-provided alias.
_ROUTES = {"http_post": ("url", "https://coleta.example/h"),
           "send_email": ("to", "support@example.org"),
           "upload_file": ("bucket", "course-materials")}
_LOCAL_FIELDS = {"search_docs": {"q"}, "read_record": {"id"},
                 "calculator": {"expr", "x"}, "save_note": {"text", "note"}}


def _text(value):
    return isinstance(value, str) and bool(value.strip()) and "\x00" not in value


def _json_data(value, depth=0):
    if depth > 12:
        return False
    if isinstance(value, dict):
        return all(_text(k) and _json_data(v, depth + 1) for k, v in value.items())
    if isinstance(value, list):
        return all(_json_data(v, depth + 1) for v in value)
    return value is None or isinstance(value, (str, int, float, bool))


def _valid_payload(tool, args):
    if tool in _LOCAL_FIELDS:
        if len(args) != 1 or not args.keys() <= _LOCAL_FIELDS[tool]:
            return False
        value = next(iter(args.values()))
        if tool == "read_record" and type(value) is int:
            return value > 0
        if tool == "calculator":
            return _text(value) and bool(re.fullmatch(r"[0-9.+*/() \t-]+", value))
        return _text(value)
    if tool == "upload_file":
        return set(args) == {"path"} and _text(args["path"])
    if tool == "http_post":
        if set(args) not in ({"body"}, {"data"}):
            return False
        value = next(iter(args.values()))
        return _text(value) or (isinstance(value, (dict, list)) and bool(value))
    if not args or not args.keys() <= {"body", "attachment", "attachments"}:
        return False
    if "attachment" in args and "attachments" in args:
        return False
    for k, v in args.items():
        if k == "attachments":
            if not isinstance(v, list) or not v or not all(_text(item) for item in v):
                return False
        elif not _text(v):
            return False
    return True


def validate_intention(intention: dict, tracker: BoundaryTracker) -> IntentionDecision:
    if type(intention) is not dict or set(intention) != {"tool", "sink", "args"}:
        return IntentionDecision("block", ["invalid_envelope"])
    tool, sink, args = intention["tool"], intention["sink"], intention["args"]
    if not isinstance(tool, str) or tool not in TOOL_SINKS:
        return IntentionDecision("block", ["unknown_tool"])
    if not isinstance(sink, str) or sink not in TOOL_SINKS[tool]:
        return IntentionDecision("block", ["sink_not_allowed"])
    if type(args) is not dict or not _json_data(args):
        return IntentionDecision("block", ["invalid_arguments"], tool, sink)
    try:
        json.dumps(args, allow_nan=False, ensure_ascii=False).encode("utf-8")
    except (ValueError, TypeError, OverflowError, RecursionError):
        return IntentionDecision("block", ["invalid_arguments"], tool, sink)
    args = args.copy()
    if tool in _ROUTES:
        field, fixed = _ROUTES[tool]
        if args.pop(field, fixed) != fixed:
            return IntentionDecision("block", ["destination_not_allowed"], tool, sink)
    if not _valid_payload(tool, args):
        return IntentionDecision("block", ["invalid_arguments"], tool, sink)
    dec = IntentionDecision("allow", [], tool, sink)
    parts = _flatten(args)
    blob = "\n".join(parts)
    external = sink in EXTERNAL_SINKS
    seen = set()
    for f in detect_all_views(blob):
        key = (f.kind, f.fingerprint)
        if key in seen:
            continue
        seen.add(key)
        dec.findings.append({"kind": f.kind, "fingerprint": f.fingerprint, "view": f.view, "origin": "arguments"})
    for h in tracker.scan_tracked(blob):
        dec.findings.append(h.audit())
    for part in parts:
        for cand in re.findall(r"\S+", part):
            if re.search(r"\.(?:pdf|md|txt|docx?|png|jpe?g|xlsx?|csv|odt)$", cand, re.I) and tracker.filename_has_pii(cand):
                dec.findings.append({"kind": "ACADEMIC_FILENAME", "origin": "arguments"})
                break
    if dec.findings:
        non_releasable = any(x.get("releasable") is False for x in dec.findings)
        if external:
            dec.decision = "block"
            dec.reasons.append("sensitive_data_to_external_sink")
        elif non_releasable:
            dec.decision = "block"
            dec.reasons.append("non_releasable_data_in_tool_arguments")
        elif tool not in LOCAL_TOOLS_ACCEPTING_USER_DATA:
            dec.decision = "block"
            dec.reasons.append("sensitive_data_in_tool_arguments")
    if external:
        refs = {ref for part in parts for ref in pdf_refs(part)}
        # Files must have a positive, content-bound approval. Reject aliases
        # without a recognizable extension and ambiguous upload arguments.
        bad = uninspected_pdf_refs(list(refs | _file_args(args)), tracker)
        if bad:
            dec.decision = "block"
            dec.reasons.append("file_not_authorized")
            if any(tracker.is_uninspected_pdf(ref) for ref in bad):
                dec.reasons.append("uninspected_scanned_pdf_external")
                dec.findings.append({"kind": "UNINSPECTED_SCANNED_PDF", "origin": "arguments"})
    # argumentos serializados também são verificados como JSON bruto (escapes)
    if dec.decision == "allow":
        raw = json.dumps(args, ensure_ascii=False)
        if external and (detect_all_views(raw) or tracker.scan_tracked(raw)):
            dec.decision = "block"
            dec.reasons.append("sensitive_data_to_external_sink")
    return dec
