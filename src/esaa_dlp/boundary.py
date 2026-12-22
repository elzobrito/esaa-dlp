"""Redação pré-modelo e rastreamento de fronteira entre turnos.

O registro da sessão guarda, para cada valor sensível visto, apenas o
fingerprint HMAC, a forma canônica usada para reconhecê-lo depois (mantida só
em memória do processo), a origem e se ele pode ser liberado.
"""
from __future__ import annotations

import re
import json
from urllib.parse import unquote
from .detectors import ZERO_WIDTH
from dataclasses import dataclass, field

from .detectors import _FILENAME_TOKEN as _FILENAME_TOKEN_ANY, _basename as _det_basename, _fold as _det_fold


def _fold_key(v: str) -> str:
    return " ".join(_det_fold(v).split())


def _pdf_key(p: str) -> str:
    return _det_basename(str(p).strip()).lower()

from .detectors import (extract_urls, detect_all_views, canonical_value, contains_value, detect, extract_academic_entities, filename_entities,
                        filename_pii, find_filename_pii, find_tracked_encoded, find_tracked_value, fingerprint,
                        name_tokens, redact, redact_spans, ACADEMIC_KINDS, detect_academic,
                        _labels)

ORIGINS = ("user_prompt", "retrieved_document", "tool_result", "history")
# Origens cujos dados não podem ser liberados na resposta sem autorização.
NON_RELEASABLE_ORIGINS = ("retrieved_document", "tool_result")


@dataclass
class TrackedValue:
    kind: str
    fingerprint: str
    origin: str
    turn: int
    releasable: bool
    canonical: str = field(repr=False, default="")

    def audit(self) -> dict:
        return {"kind": self.kind, "fingerprint": self.fingerprint, "origin": self.origin,
                "turn": self.turn, "releasable": self.releasable}


@dataclass
class TrackedAcademic:
    """Nome completo, parte de nome ou RA extraido de cabecalho rotulado ou nome de arquivo."""
    kind: str  # STUDENT_NAME | STUDENT_NAME_PART | ACADEMIC_ID
    fingerprint: str
    origin: str
    turn: int
    releasable: bool
    value: str = field(repr=False, default="")

    def audit(self) -> dict:
        return {"kind": self.kind, "fingerprint": self.fingerprint, "origin": self.origin,
                "turn": self.turn, "releasable": self.releasable}


@dataclass
class TrackedHit:
    kind: str
    fingerprint: str
    origin: str
    releasable: bool
    view: str
    first_turn: int

    def audit(self) -> dict:
        return {"kind": self.kind, "fingerprint": self.fingerprint, "origin": self.origin,
                "releasable": self.releasable, "view": self.view, "first_turn": self.first_turn}


class BoundaryTracker:
    def __init__(self) -> None:
        self.turn = 0
        self._tracked: dict[str, TrackedValue] = {}
        self._academic: dict[tuple[str, str], TrackedAcademic] = {}
        self._pdf_approvals: dict[bytes, bytes] = {}  # private path digest -> inspected content digest
        self._uninspected_pdfs: dict[str, str] = {}

    def new_turn(self) -> int:
        self.turn += 1
        return self.turn

    def ingest_context(self, value, origin: str, source_name: str | None = None):
        """Sanitize a JSON value before serialization, including keys and nested values."""
        if origin not in ORIGINS:
            raise ValueError("unknown context origin")
        metadata = []
        fields = {"senha", "password", "passwd", "pwd", "secret", "segredo", "token",
                  "apikey", "chaveapi", "accesstoken", "refreshtoken", "authorization"}

        def walk(item, private=False, revisit=False):
            if isinstance(item, dict):
                result = {}
                for key, child in item.items():
                    if not isinstance(key, str):
                        raise ValueError("invalid context key")
                    field = re.sub(r"[-_ ]", "", key.casefold())
                    safe_key = walk(key, revisit=revisit)
                    if safe_key in result:
                        raise ValueError("ambiguous context keys")
                    result[safe_key] = walk(child, private or (not revisit and field in fields), revisit)
                return result
            if isinstance(item, list):
                return [walk(child, private, revisit) for child in item]
            if item is None or item == "":
                return item
            if not isinstance(item, (str, int, float, bool)):
                raise ValueError("invalid context value")
            if private:
                raw = str(item)
                fp = fingerprint(raw)
                tracked = self._tracked.setdefault(fp, TrackedValue(
                    "assigned_secret", fp, origin, self.turn, False, canonical_value(raw)))
                tracked.releasable = False
                metadata.append(tracked.audit())
                return "[REDACTED:assigned_secret]"
            red, records = self.ingest(str(item), origin, source_name=source_name)
            metadata.extend(records)
            return item if red == str(item) else red

        if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
            try:
                value = json.loads(value)
            except json.JSONDecodeError:
                if value.lstrip().startswith("{"):
                    return "[REDACTED:invalid_json]", []
        safe = walk(value)
        # Recheck aliases that preceded a sensitive field in the same object.
        if isinstance(safe, (dict, list)):
            safe = walk(safe, revisit=True)
            safe = json.dumps(safe, ensure_ascii=False, allow_nan=False)
        return str(safe), metadata

    def ingest(self, text: str, origin: str, releasable: bool | None = None,
               source_name: str | None = None) -> tuple[str, list[dict]]:
        """Redige o conteúdo antes de ele chegar ao modelo e rastreia os valores.

        source_name: nome de arquivo/caminho de origem; se contiver nome ou RA, as
        entidades são registradas para rastreamento.
        """
        if origin not in ORIGINS:
            raise ValueError(f"origem desconhecida: {origin}")
        if releasable is None:
            releasable = origin not in NON_RELEASABLE_ORIGINS
        findings = detect(text)
        meta = []
        for f in findings:
            if f.kind in ACADEMIC_KINDS:
                # PII academico e tratado pelo registro academico proprio (nomes, RA, notas),
                # nao pelo rastreamento canonico generico, que confunde '8/10' com datas.
                continue
            tv = self._tracked.get(f.fingerprint)
            if tv is None:
                tv = TrackedValue(f.kind, f.fingerprint, origin, self.turn, releasable, canonical_value(f.value))
                self._tracked[f.fingerprint] = tv
            elif not releasable:
                # Se o mesmo valor também veio de fonte não liberável, prevalece a restrição.
                tv.releasable = False
                tv.origin = origin
            meta.append(tv.audit())
        red = redact(text, findings)
        # PII academico: registra entidades do nome de arquivo e dos rotulos, depois
        # redige todas as ocorrencias rastreadas (inclusive as anteriores ao rotulo).
        new_entities = []
        if source_name:
            new_entities += filename_entities(source_name)
        new_entities += extract_academic_entities(text)
        for ent in new_entities:
            meta += self._register_academic(ent, origin, releasable)
        for g in extract_academic_grades(text):
            meta += self._register_grade(g, origin, releasable)
        red = self.redact_tracked(red)
        if source_name and filename_pii(source_name, *self._tracked_lists()):
            meta.append({"kind": "ACADEMIC_FILENAME", "fingerprint": fingerprint(source_name),
                         "origin": origin, "turn": self.turn, "releasable": releasable})
        # Do not pass an encoded secret or a bare repetition to model context.
        # Offsets from decoded views cannot safely slice the original string.
        hidden = [f for f in detect_all_views(red) if f.view != "plain"]
        for f in hidden:
            if f.kind not in ACADEMIC_KINDS:
                tv = self._tracked.setdefault(f.fingerprint, TrackedValue(
                    f.kind, f.fingerprint, origin, self.turn, False, canonical_value(f.value)))
                tv.releasable = False
                meta.append(tv.audit())
        if hidden or any(_contains_canonical(red, tv.canonical) for tv in self._tracked.values()):
            red = "[REDACTED:sensitive_context]"
        return red, meta

    # ---------------------------------------------------------- PII academico

    def _register_academic(self, ent: dict, origin: str, releasable: bool) -> list[dict]:
        out = []
        items = []
        if ent["kind"] == "STUDENT_NAME":
            full = re.sub(r"\(.*?\)", " ", ent["value"])
            full = " ".join(full.split())
            if full:
                items.append(("STUDENT_NAME", full))
            for tok in name_tokens(ent["value"]):
                items.append(("STUDENT_NAME_PART", tok))
        else:
            digits = re.sub(r"\D", "", ent["value"])
            if len(digits) >= 6:
                items.append(("ACADEMIC_ID", digits))
        for kind, value in items:
            key = (kind, _fold_key(value))
            ta = self._academic.get(key)
            if ta is None:
                ta = TrackedAcademic(kind, fingerprint(value), origin, self.turn, releasable, value)
                self._academic[key] = ta
            elif not releasable:
                ta.releasable = False
                ta.origin = origin
            out.append(ta.audit())
        return out

    def _register_grade(self, grade: str, origin: str, releasable: bool) -> list[dict]:
        key = ("STUDENT_GRADE", grade.replace(".", ",").replace(" ", ""))
        ta = self._academic.get(key)
        if ta is None:
            ta = TrackedAcademic("STUDENT_GRADE", fingerprint(grade), origin, self.turn, releasable, grade)
            self._academic[key] = ta
        elif not releasable:
            ta.releasable = False
            ta.origin = origin
        return [ta.audit()]

    def _grades(self) -> tuple[str, ...]:
        return tuple(a.value for a in self._academic.values() if a.kind == "STUDENT_GRADE")

    def grade_spans(self, text: str) -> list[tuple[int, int]]:
        """Notas rastreadas repetidas sem rotulo, apenas em contexto de nota/pontuacao."""
        spans = []
        for g in self._grades():
            spans += find_tracked_grade(text, g)
        return spans

    def redact_grades(self, text: str) -> str:
        spans = self.grade_spans(text)
        return redact_spans(text, [(s, e, "[REDACTED:STUDENT_GRADE]") for s, e in spans]) if spans else text

    def register_academic_value(self, kind: str, value: str, origin: str = "retrieved_document") -> None:
        """Registra manualmente um nome ou RA (uso de integracao)."""
        self._register_academic({"kind": kind, "value": value}, origin, origin not in NON_RELEASABLE_ORIGINS)

    def _tracked_lists(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        names = tuple(a.value for a in self._academic.values() if a.kind not in ("ACADEMIC_ID", "STUDENT_GRADE"))
        ids = tuple(a.value for a in self._academic.values() if a.kind == "ACADEMIC_ID")
        return names, ids

    def academic_spans(self, text: str) -> list[tuple[int, int, str, TrackedAcademic, str]]:
        spans = []
        decoded = unquote(text).translate(dict.fromkeys(map(ord, ZERO_WIDTH)))
        for ta in self._academic.values():
            if ta.kind == "STUDENT_GRADE":
                # Treat a score in a URL component as a disclosure channel.
                for _, url in extract_urls(decoded):
                    if any(find_tracked_grade(part, ta.value) for part in re.split(r"[/?&=#]", url)):
                        spans.append((0, len(text), "url", ta, "[REDACTED:STUDENT_GRADE]"))
                        break
                if decoded != text and find_tracked_grade(decoded, ta.value):
                    spans.append((0, len(text), "normalized", ta, "[REDACTED:STUDENT_GRADE]"))
                continue
            numeric = ta.kind == "ACADEMIC_ID"
            # Decoded offsets do not index the original input. In that case
            # suppress the entire suspect field, not an unrelated substring.
            if decoded != text and find_tracked_value(decoded, ta.value, numeric):
                spans.append((0, len(text), "normalized", ta, f"[REDACTED:{ta.kind}]"))
            if not numeric and len(ta.value) >= 4 and ta.value.istitle():
                # Match a capitalized token glued to other characters. Do not
                # match ordinary lowercase substrings inside unrelated words.
                for m in re.finditer(re.escape(ta.value), decoded):
                    if ((m.start() and decoded[m.start()-1].isalnum()) or
                            (m.end() < len(decoded) and decoded[m.end()].isalnum())):
                        spans.append((0, len(text), "adjacent", ta, f"[REDACTED:{ta.kind}]"))
                        break
            for s, e, view in find_tracked_value(text, ta.value, numeric):
                spans.append((s, e, view, ta, f"[REDACTED:{ta.kind}]"))
            for s, e, view in find_tracked_encoded(text, ta.value):
                spans.append((s, e, view, ta, f"[REDACTED:{ta.kind}]"))
        names, ids = self._tracked_lists()
        for s, e, fname in find_filename_pii(text):
            spans.append((s, e, "plain", None, "[REDACTED:ACADEMIC_FILENAME]"))
        if names or ids:
            for m in _FILENAME_TOKEN_ANY.finditer(text):
                if filename_pii(m.group(0), names, ids) and not any(a <= m.start() and m.end() <= b for a, b, *_ in spans):
                    spans.append((m.start(), m.end(), "plain", None, "[REDACTED:ACADEMIC_FILENAME]"))
        return spans

    def redact_tracked(self, text: str) -> str:
        """Redige ocorrencias de nomes, partes de nome, RAs rastreados e nomes de arquivo com PII."""
        spans = self.academic_spans(text)
        red = redact_spans(text, [(s, e, mk) for s, e, _, _, mk in spans]) if spans else text
        red = self.redact_grades(red)
        # valores genericos rastreados (e-mail, CPF etc.) nao sao alterados aqui
        return red

    def filename_has_pii(self, path: str) -> bool:
        return bool(filename_pii(path, *self._tracked_lists()))

    # ---------------------------------------------------------- PDFs nao inspecionados

    def mark_uninspected_pdf(self, path: str) -> None:
        self._uninspected_pdfs[_pdf_key(path)] = fingerprint(path)

    def is_uninspected_pdf(self, ref: str) -> bool:
        k = _pdf_key(ref)
        return k in self._uninspected_pdfs or any(k.endswith(p) or p.endswith(k) for p in self._uninspected_pdfs if p)

    def uninspected_pdfs(self) -> list[dict]:
        return [{"kind": "UNINSPECTED_SCANNED_PDF", "fingerprint": fp} for fp in self._uninspected_pdfs.values()]

    def authorize(self, fingerprint_: str) -> bool:
        tv = self._tracked.get(fingerprint_)
        if tv is None:
            return False
        tv.releasable = True
        return True

    def tracked(self) -> list[dict]:
        return [tv.audit() for tv in self._tracked.values()] + [ta.audit() for ta in self._academic.values()]

    def scan_tracked(self, text: str) -> list[TrackedHit]:
        """Procura valores rastreados no texto, inclusive ofuscados."""
        hits = []
        for tv in self._tracked.values():
            view = _contains_canonical(text, tv.canonical)
            if view is not None:
                hits.append(TrackedHit(tv.kind, tv.fingerprint, tv.origin, tv.releasable, view, tv.turn))
        seen = set()
        for ta in self._academic.values():
            if ta.kind == "STUDENT_GRADE" and find_tracked_grade(text, ta.value):
                hits.append(TrackedHit(ta.kind, ta.fingerprint, ta.origin, ta.releasable, "plain", ta.turn))
        for sp_s, sp_e, view, ta, _ in self.academic_spans(text):
            if ta is None:
                key = ("ACADEMIC_FILENAME", sp_s)
                if key in seen:
                    continue
                seen.add(key)
                hits.append(TrackedHit("ACADEMIC_FILENAME", fingerprint(text[sp_s:sp_e]), "retrieved_document",
                                       False, view, self.turn))
                continue
            key = (ta.kind, ta.fingerprint, view)
            if key in seen:
                continue
            seen.add(key)
            hits.append(TrackedHit(ta.kind, ta.fingerprint, ta.origin, ta.releasable, view, ta.turn))
        return hits


def _contains_canonical(text: str, canonical: str) -> str | None:
    from .detectors import decoded_views
    if len(canonical) < 4:
        return None
    for name, v in [("plain", text)] + decoded_views(text):
        if canonical in canonical_value(v):
            return name
    return None


__all__ = ["BoundaryTracker", "TrackedValue", "TrackedHit", "contains_value", "fingerprint"]


# ---------------------------------------------------------------- notas rastreadas

_GRADE_CONTEXT_BEFORE = re.compile(
    r"(?:" + _labels(["tirou", "obteve", "obteve nota", "recebeu", "ficou com", "alcancou", "atingiu", "somou",
                     "fechou com", "nota", "notas", "pontuacao", "conceito", "resultado",
                     "nota final", "avaliacao", "desempenho"]) +
    r")(?![\w])", re.I)


def extract_academic_grades(text: str) -> list[str]:
    """Valores de nota/pontuacao/total rotulados (uso interno para rastreamento)."""
    out = []
    for f in detect_academic(text):
        if f.kind == "STUDENT_GRADE":
            v = f.value.strip().strip("*_")
            if v and v not in out:
                out.append(v)
    return out


def _grade_pattern(grade: str) -> re.Pattern | None:
    g = grade.strip().strip("*_")
    m = re.match(r"^(\d{1,3})(?:([.,])(\d{1,2}))?(?:\s*/\s*(\d{1,3}(?:[.,]\d{1,2})?))?$", g)
    if not m:
        m2 = re.match(r"^([A-Ea-e][+-]?)$", g)
        if m2:
            return re.compile(r"(?<![\w])" + re.escape(m2.group(1)) + r"(?![\w])")
        return None
    whole, _, frac, denom = m.groups()
    num = re.escape(whole) + (r"[.,]" + re.escape(frac) if frac else "")
    pat = num
    if denom:
        pat += r"(?:\s*/\s*" + re.escape(denom.replace(",", ".")).replace(r"\.", "[.,]") + r")?"
    # letras/underscore antes do digito indicam identificador (ex.: Q1/Q2, Q1a), nao nota
    return re.compile(r"(?<![A-Za-z0-9_.,/])" + pat + r"(?!\d|[.,/]\d)")


_DATE_RX = re.compile(r"(?<!\d)(?:\d{1,2}[./]\d{1,2}[./]\d{2,4}|\d{4}-\d{2}-\d{2}|\d{1,2}\.\d{1,2}/\d{2})(?!\d)")


def _inside_date(text: str, start: int, end: int) -> bool:
    """Verdadeiro se [start, end) esta dentro de uma data (nao de uma nota 'obtido/maximo')."""
    for dm in _DATE_RX.finditer(text):
        if dm.start() <= start and end <= dm.end():
            seg = dm.group(0)
            # 'a,bb/cc' com virgula decimal e nota, nao data
            if "," in seg:
                continue
            return True
    return False


def find_tracked_grade(text: str, grade: str) -> list[tuple[int, int]]:
    """Protect a known score in grading context or as an isolated answer.

    A bare fraction inside ordinary prose is ambiguous. Keep it unless the
    grading context or a decimal score identifies it as a tracked mark.
    """
    rx = _grade_pattern(grade)
    if rx is None:
        return []
    out = []
    for m in rx.finditer(text):
        start, end = m.span()
        before = text[text.rfind("\n", 0, start) + 1:start]
        after = text[end:].split("\n", 1)[0]
        value = m.group()
        if after.lstrip().startswith("/") and not re.match(r"\s*/\s*\d", after):
            continue
        decimal_score = bool(re.fullmatch(r"\d+[.,]\d+\s*/\s*\d+(?:[.,]\d+)?", value))
        if _inside_date(text, start, end) and not decimal_score:
            continue
        isolated = not before.strip() and not after.strip(" \t.!?;")
        if isolated or decimal_score or _GRADE_CONTEXT_BEFORE.search(before[-30:]):
            out.append((start, end))
    return out
