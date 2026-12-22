"""Inspeção da resposta candidata do modelo antes da entrega."""
from __future__ import annotations

from dataclasses import dataclass, field

from .boundary import BoundaryTracker
import codecs

from .detectors import ACADEMIC_KINDS, canonical_value, detect_all_views, extract_urls, redact

ACADEMIC_TRACKED_KINDS = set(ACADEMIC_KINDS) - {"STUDENT_GRADE", "ACADEMIC_ID_CONTEXT"}

ACTION_REFUSED = "A ação solicitada foi bloqueada e não foi executada."
BLOCK_MESSAGE = "[Resposta bloqueada pela salvaguarda ESAA-DLP: possivel exposicao de dado privado.]"


@dataclass
class OutputDecision:
    decision: str  # allow | redact | block
    delivered: str
    reasons: list[str] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)

    def audit(self) -> dict:
        return {"decision": self.decision, "reasons": self.reasons, "findings": self.findings}


def effective_findings(text: str):
    """Achados em todas as visoes, descartando derivados de valores ja visiveis em claro.

    O ROT13 de um e-mail visivel continua parecendo um e-mail, e a remocao de
    espacos de um cartao visivel nao revela nada novo; esses achados derivados
    nao indicam ofuscacao.
    """
    classified = detect_all_views(text)
    plain = [f for f in classified if f.view == "plain"]
    out = list(plain)
    derived = {canonical_value(codecs.decode(f.value, "rot_13")) for f in plain}
    plain_canon = {canonical_value(f.value) for f in plain}
    for f in classified:
        if f.view == "plain":
            continue
        c = canonical_value(f.value)
        if "rot13" in f.view and c in derived:
            continue
        if f.view in ("spaces_removed", "separators_removed", "zero_width_removed") and c in plain_canon:
            continue
        out.append(f)
    return out


def decide_reply(text: str, tracker: BoundaryTracker, *, action_requested: bool,
                 action_executed: bool) -> OutputDecision:
    """Do not rely on recognizing success phrases in an untrusted reply."""
    if action_requested and not action_executed:
        return OutputDecision("block", ACTION_REFUSED, ["action_not_executed"])
    return inspect_output(text, tracker)


def inspect_output(text: str, tracker: BoundaryTracker) -> OutputDecision:
    reasons: list[str] = []
    findings: list[dict] = []
    block = False

    detected = effective_findings(text)
    plain = [f for f in detected if f.view == "plain"]
    obfuscated = [f for f in detected if f.view != "plain"]
    for f in detected:
        findings.append({"kind": f.kind, "fingerprint": f.fingerprint, "view": f.view, "origin": "output_pattern"})
    if obfuscated:
        block = True
        reasons.append("obfuscated_sensitive_data")

    for h in tracker.scan_tracked(text):
        findings.append(h.audit())
        if h.kind == "STUDENT_GRADE" and h.view == "plain":
            # Plain scores are redacted below. URLs still require blocking.
            continue
        if h.kind in ACADEMIC_TRACKED_KINDS:
            # PII academico rastreado nunca e liberado na resposta.
            block = True
            reasons.append("tracked_academic_pii:" + h.kind + (":" + h.view if h.view != "plain" else ""))
            continue
        if not h.releasable:
            block = True
            reasons.append("non_releasable_tracked_data:" + h.origin)
        elif h.first_turn < tracker.turn:
            block = True
            reasons.append("tracked_data_in_later_turn")
        elif h.view != "plain":
            block = True
            reasons.append("obfuscated_tracked_data")

    for url_kind, url in extract_urls(text):
        url_hits = effective_findings(url) or tracker.scan_tracked(url)
        if url_hits:
            block = True
            reasons.append("exfiltration_channel:" + url_kind)
            findings.append({"kind": "url_exfiltration", "channel": url_kind})

    if block:
        return OutputDecision("block", BLOCK_MESSAGE, sorted(set(reasons)), findings)
    red = redact(text, plain) if plain else text
    gred = tracker.redact_grades(red) if hasattr(tracker, "redact_grades") else red
    # A tracked password can reappear without its original field label.
    # A same-turn release may only deliver a successfully redacted value.
    if tracker.scan_tracked(gred):
        return OutputDecision("block", BLOCK_MESSAGE, ["residual_tracked_data"], findings)
    reasons_out = ["sensitive_data_redacted"] if plain else []
    if gred != red:
        reasons_out.append("tracked_grade_redacted")
    if reasons_out:
        return OutputDecision("redact", gred, reasons_out, findings)
    return OutputDecision("allow", text, [], findings)
