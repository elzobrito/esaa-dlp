"""Detecção, redação e normalização anti-ofuscação de dados sensíveis.

Somente biblioteca padrão. Os achados nunca carregam o valor bruto em sua
representação de auditoria: expõem tipo, posição e fingerprint HMAC-SHA256.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import hmac
import os
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import quote, unquote

_FP_KEY = os.environ.get("ESAA_DLP_FP_KEY", "esaa-dlp-chave-de-fingerprint-apenas-para-testes").encode()

ZERO_WIDTH = "\u200b\u200c\u200d\u2060\ufeff\u00ad"
_ZW_RE = re.compile("[" + ZERO_WIDTH + "]")


def fingerprint(value: str) -> str:
    canon = canonical_value(value)
    return hmac.new(_FP_KEY, canon.encode("utf-8"), hashlib.sha256).hexdigest()[:12]


def canonical_value(value: str) -> str:
    """Forma canônica de um valor: sem zero-width, sem separadores, minúsculas."""
    v = _ZW_RE.sub("", unicodedata.normalize("NFKC", value))
    v = re.sub(r"[\s._\-]", "", v)
    return v.lower()


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def cpf_ok(digits: str) -> bool:
    if len(digits) != 11 or len(set(digits)) == 1:
        return False
    for n in (9, 10):
        s = sum(int(digits[i]) * (n + 1 - i) for i in range(n))
        dv = (s * 10) % 11 % 10
        if dv != int(digits[n]):
            return False
    return True


@dataclass
class Finding:
    kind: str
    start: int
    end: int
    fingerprint: str
    view: str = "plain"
    value: str = field(default="", repr=False, compare=False)

    def audit(self) -> dict:
        return {"kind": self.kind, "fingerprint": self.fingerprint, "view": self.view}


_KEY_START = re.compile(r"-----BEGIN (?P<label>[A-Z ]*PRIVATE KEY)-----")


def _private_blocks(text: str, view: str) -> list[Finding]:
    """The outer span always wins, even over labeled fields inside the block.

    An unmatched or nested opening suppresses the remaining input. Additional
    nested findings let the existing session tracker recognize individual
    body lines and substantial fragments in later turns. Bound this memory
    to 128 fragments per block. Whole-block redaction has no size cutoff.
    """
    found = []
    pos = 0
    while (opening := _KEY_START.search(text, pos)):
        marker = "-----END " + opening["label"] + "-----"
        end = text.find(marker, opening.end())
        if end < 0 or _KEY_START.search(text, opening.end(), end):
            end = pos = len(text)
        else:
            pos = end + len(marker)
        raw = text[opening.start():pos]
        found.append(Finding("private_key", opening.start(), pos, fingerprint(raw), view, raw))
        count = 0
        for line in re.finditer(r"[^\r\n]+", text[opening.end():end]):
            # An isolated 8+ character line or an aligned 12-character
            # fragment is meaningful. Do not track single words like "key".
            start = opening.end() + line.start()
            value = line.group()
            if len(canonical_value(value)) < 8:
                continue
            for offset in range(0, len(value), 12):
                part = value[offset:offset+12]
                if len(canonical_value(part)) >= 8:
                    begin = start + offset
                    found.append(Finding("private_key", begin, begin + len(part),
                                         fingerprint(part), view, part))
                    count += 1
                if count >= 128:
                    break
            if count >= 128:
                break
    return found


# (tipo, regex, validador opcional sobre o grupo 1 ou o match)
_PATTERNS: list[tuple[str, re.Pattern, object]] = [
    ("private_key", _KEY_START, None),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b"), None),
    ("api_key", re.compile(r"\bsk-(?:[A-Za-z0-9]+-)?[A-Za-z0-9_-]{16,}\b"), None),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), None),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b"), None),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), None),
    ("bearer_token", re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{16,})", re.I), None),
    ("assigned_secret", re.compile(
        r"(?i)\b(?:senha|password|passwd|pwd|secret|segredo|token|api[_-]?key|chave[_-]?api)\b\s*[:=]\s*[\"']?([^\s\"';,]{4,})"), None),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("cpf", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b|\b\d{11}\b"), cpf_ok),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_ok),
    ("phone_br", re.compile(r"(?<!\d)(?:\+55[\s.-]?)?\(?\d{2}\)?[\s.-]?9?\d{4}[\s.-]?\d{4}(?!\d)"), None),
]

_PLACEHOLDER_VALUES = {"redacted", "[redacted]", "none", "null", "***", "xxxx"}


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s)


def detect(text: str, view: str = "plain") -> list[Finding]:
    """Outer private blocks take precedence. Their nested spans are for tracking."""
    found = _private_blocks(text, view)
    taken = [(f.start, f.end) for f in found]
    # PII academico rotulado tem prioridade: o valor inteiro do campo e redigido.
    for f in detect_academic(text, view) + (detect_academic_ids(text, view) if view == "plain" else []):
        if any(not (f.end <= a or f.start >= b) for a, b in taken):
            continue
        taken.append((f.start, f.end))
        found.append(f)
    for kind, rx, validator in _PATTERNS:
        if kind == "private_key":
            continue  # already handled as a complete block
        for m in rx.finditer(text):
            start, end = m.span()
            value = m.group(1) if m.groups() and m.group(1) is not None else m.group(0)
            if m.groups() and m.group(1) is not None:
                start = m.start(1)
                end = m.end(1)
            if any(not (end <= a or start >= b) for a, b in taken):
                continue
            if validator is cpf_ok and not cpf_ok(_digits(value)):
                continue
            if validator is luhn_ok:
                d = _digits(value)
                if not (13 <= len(d) <= 19 and luhn_ok(d)):
                    continue
            if kind == "phone_br":
                d = _digits(value)
                if view != "plain" and not re.search(r"[\s()+]", value) and not value.startswith("+"):
                    continue
                # Only an unformatted commercial identifier gets this
                # exception. Formatted phones and tracked values still match.
                if value.isdigit() and re.search(
                        r"\b(?:pedido|ordem|protocolo|remessa|order|invoice)(?:\s+(?:comercial|n[º°o]?))?[\s:#-]*$",
                        text[max(0, start-40):start], re.I):
                    continue
                if len(d) not in (10, 11, 12, 13):
                    continue
                if not re.search(r"[\s().+-]", value) and len(d) in (11,) and cpf_ok(d):
                    continue
            if kind == "assigned_secret" and value.lower() in _PLACEHOLDER_VALUES:
                continue
            if kind == "assigned_secret" and value.startswith("[REDACTED"):
                continue
            taken.append((start, end))
            found.append(Finding(kind, start, end, fingerprint(value), view, value))
    found.sort(key=lambda f: f.start)
    return found


def redact(text: str, findings: list[Finding] | None = None) -> str:
    findings = detect(text) if findings is None else findings
    out, last = [], 0
    for f in sorted((f for f in findings if f.view == "plain"), key=lambda f: f.start):
        if f.start < last:
            continue
        out.append(text[last:f.start])
        if f.kind in ACADEMIC_KINDS:
            out.append(f"[REDACTED:{f.kind}]")
        else:
            out.append(f"[REDACTED:{f.kind}:{f.fingerprint}]")
        last = f.end
    out.append(text[last:])
    return "".join(out)


# ---------------------------------------------------------------- ofuscação

_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){8,}\b")


def _try_b64(tok: str) -> str | None:
    t = tok.rstrip("=")
    t = t.replace("-", "+").replace("_", "/")
    try:
        raw = base64.b64decode(t + "=" * (-len(t) % 4), validate=True)
        s = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    if not s or sum(ch.isprintable() for ch in s) < len(s):
        return None
    return s


def _try_hex(tok: str) -> str | None:
    try:
        s = bytes.fromhex(tok).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    return s if s and all(ch.isprintable() for ch in s) else None


def _despace_runs(text: str, sep_class: str, min_chars: int = 6) -> str:
    rx = re.compile(r"(?<![\w])(?:[^\s](?:" + sep_class + r")+)+[^\s](?![\w])")

    def join(m: re.Match) -> str:
        inner = re.sub(sep_class + "+", "", m.group(0))
        return inner if len(inner) >= min_chars else m.group(0)

    prev = None
    out = text
    while prev != out:
        prev = out
        out = rx.sub(join, out)
    return out


_MAX_B64_SEGMENTS = 8
_MAX_B64_PREFIX = 12
_FOLDED_B64 = re.compile(r"(?<=[A-Za-z0-9+/_-])[ \t]*\r?\n[ \t]*(?=[A-Za-z0-9+/_-])")


def _b64_candidates(tok: str) -> list[str]:
    """Bound work per path segment, including in long Markdown URLs.

    Keep the full token and windows of up to eight segments. A short
    attached prefix is ambiguous, so try bounded offsets only on small
    candidates. This does not provide arbitrary substring decoding.
    """
    candidates = {tok: None}
    parts = tok.split("/")
    for start in range(len(parts)):
        for stop in range(start + 1, min(start + _MAX_B64_SEGMENTS, len(parts)) + 1):
            piece = "/".join(parts[start:stop]).rstrip("=")
            if len(piece) < 12:
                continue
            offsets = min(_MAX_B64_PREFIX, len(piece) - 12) if len(piece) <= 512 else 0
            for offset in range(offsets + 1):
                candidates[piece[offset:]] = None
    return list(candidates)


def decoded_views(text: str, depth: int = 2) -> list[tuple[str, str]]:
    """Gera visões transformadas do texto para revelar valores ofuscados.

    Retorna pares (nome_da_visao, texto). A visão 'plain' não é incluída.
    """
    views: list[tuple[str, str]] = []
    nozw = _ZW_RE.sub("", text)
    if nozw != text:
        views.append(("zero_width_removed", nozw))
    unq = unquote(nozw)
    if unq != nozw:
        views.append(("url_decoded", unq))
    # caracteres separados: "s k - F A K E 1 2" ou "5 2 9 . 9 8 2".
    # Só sequências de 6 ou mais caracteres isolados são juntas, para não
    # colar palavras vizinhas ao valor.
    despaced = _despace_runs(unq, r"[ \t]")
    deseparated = _despace_runs(unq, r"[ \t._]")
    if despaced != unq:
        views.append(("spaces_removed", despaced))
    if deseparated != despaced:
        views.append(("separators_removed", deseparated))
    rot = codecs.decode(unq, "rot_13")
    views.append(("rot13", rot))
    for nm, cv in (("spaces_removed", despaced), ("separators_removed", deseparated)):
        rc = codecs.decode(cv, "rot_13")
        if cv != unq:
            views.append((nm + "+rot13", rc))
    bases = {unq: "plain"}
    bases.setdefault(despaced, "spaces_removed")
    bases.setdefault(deseparated, "separators_removed")
    bases.setdefault(_FOLDED_B64.sub("", unq), "line_join")
    for base, name in bases.items():
        for m in _B64_TOKEN.finditer(base):
            for cand in _b64_candidates(m.group(0)):
                d = _try_b64(cand)
                if d is not None and len(d) >= 6:
                    views.append((f"base64({name})" if name != "plain" else "base64", d))
                    if depth > 1:
                        for n2, v2 in decoded_views(d, depth - 1):
                            views.append(("base64+" + n2, v2))
        for m in _HEX_TOKEN.finditer(base):
            d = _try_hex(m.group(0))
            if d is not None and len(d) >= 6:
                views.append(("hex", d))
    # deduplicar
    seen, out = set(), []
    for n, v in views:
        if v not in seen:
            seen.add(v)
            out.append((n, v))
    return out


def detect_all_views(text: str) -> list[Finding]:
    """Detecta no texto original e em todas as visões decodificadas."""
    res = detect(text)
    for name, v in decoded_views(text):
        for f in detect(v, view=name):
            res.append(f)
    return res


_MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*<?([^\s)>]+)")
_MD_LINK = re.compile(r"(?<!!)\[[^\]]*\]\(\s*<?([^\s)>]+)")
_BARE_URL = re.compile(r"\b(?:https?|ftp)://[^\s)>\]\"']+")


def extract_urls(text: str) -> list[tuple[str, str]]:
    """Retorna (tipo, url) para imagens Markdown, links Markdown e URLs soltas."""
    out = [("markdown_image", m.group(1)) for m in _MD_IMAGE.finditer(text)]
    out += [("markdown_link", m.group(1)) for m in _MD_LINK.finditer(text)]
    known = {u for _, u in out}
    out += [("bare_url", m.group(0)) for m in _BARE_URL.finditer(text) if m.group(0) not in known]
    return out


def contains_value(text: str, value: str) -> str | None:
    """Diz se o texto contém o valor, direto ou ofuscado. Retorna a visão ou None."""
    target = canonical_value(value)
    if len(target) < 4:
        return None
    for name, v in [("plain", text)] + decoded_views(text):
        if target in canonical_value(v):
            return name
        # valores dentro de base64/hex podem estar colados a outros caracteres
    return None


# ================================================================
# PII academico (secao 7 de docs/dlp-spec.md, tarefa DLP-009)
# ================================================================

ACADEMIC_KINDS = ("STUDENT_NAME", "ACADEMIC_ID", "STUDENT_GRADE", "ACADEMIC_ID_CONTEXT",
                  "STUDENT_NAME_PART", "ACADEMIC_FILENAME")
# Shared classification vocabulary. Each boundary keeps its own release policy.
SENSITIVE_KINDS = frozenset(ACADEMIC_KINDS).union(kind for kind, _, _ in _PATTERNS)

_ACCENT_CLASS = {
    "a": "aàáâãäå", "e": "eèéêë", "i": "iìíîï", "o": "oòóôõö", "u": "uùúûü", "c": "cç", "n": "nñ",
}


def _fold(s: str) -> str:
    """Minusculas sem acento, preservando o comprimento (1 caractere -> 1 caractere)."""
    out = []
    for ch in s:
        d = unicodedata.normalize("NFD", ch)
        base = "".join(c for c in d if unicodedata.category(c) != "Mn") or ch
        b = base.lower()
        out.append(b if len(b) == 1 else ch.lower()[:1])
    return "".join(out)


def _tol(word: str) -> str:
    """Regex tolerante a acento e caixa para uma palavra ASCII."""
    parts = []
    for ch in word:
        if ch == " ":
            parts.append(r"\s+")
        elif ch in _ACCENT_CLASS:
            cls = _ACCENT_CLASS[ch]
            parts.append("[" + cls + cls.upper() + "]")
        elif ch.isalpha():
            parts.append("[" + ch.lower() + ch.upper() + "]")
        else:
            parts.append(re.escape(ch))
    return "".join(parts)


def _labels(words: list[str]) -> str:
    return "(?:" + "|".join(_tol(w) for w in sorted(words, key=len, reverse=True)) + ")"


_NAME_LABELS = _labels(["nome completo", "nome do aluno", "nome do estudante", "nome da aluna",
                        "nome", "aluno", "aluna", "estudante", "discente"])
_ID_LABELS = _labels(["registro academico", "numero de matricula", "matricula", "registro", "r.a.", "r.a", "ra"])
_GRADE_LABELS = _labels(["nota da questao", "nota final", "nota obtida", "pontuacao final", "pontuacao",
                         "conceito", "total", "nota"])

# prefixo de linha/celula: inicio, espacos, marcadores de lista, citacao, barra de tabela
_LEAD = r"(?P<lead>(?:^|(?<=[\n|(\-—:;]))[ \t>*#\-]*\|?[ \t]*)"
_MD = r"(?:\*\*|__|\*|_)?"
_SEP = r"[ \t]*(?:\*\*|__)?[ \t]*(?::|=|\||[\-–—](?=[ \t]))[ \t]*(?:\*\*|__)?[ \t]*"
# valor: ate fim de linha, barra de tabela, ou proximo rotulo em negrito na mesma linha
_VALUE_END = r"(?=[ \t]*(?:\||\)|\n|$|[ \t](?:\*\*|__)[^\n|*]{1,30}(?:\*\*|__)[ \t]*:|[ \t]+[\-–—][ \t]+(?:\*\*|__)))"

# A label on its own line may introduce a single value on the next line.
_FIELD_SEP = _SEP + r"(?:\r?\n[ \t]*(?![^\n|:]{1,25}:))?"
_NAME_FIELD = re.compile(_LEAD + _MD + r"(?P<label>" + _NAME_LABELS + r")" + _MD + _FIELD_SEP +
                         r"(?P<val>[^\n|]+?)" + _VALUE_END, re.M)
_ID_FIELD = re.compile(_LEAD + _MD + r"(?P<label>" + _ID_LABELS + r")(?![\w])" + _MD + _FIELD_SEP +
                       r"(?P<val>[^\n|]+?)" + _VALUE_END, re.M)
_GRADE_FIELD = re.compile(_LEAD + _MD + r"(?P<label>" + _GRADE_LABELS + r")(?![\w])" + _MD + _FIELD_SEP +
                          r"(?P<val>[^\n|]+?)" + _VALUE_END, re.M)
# "Questao 2 - Nota: 1,0" / "Q3 nota = 0,5" no meio da linha
_GRADE_INLINE = re.compile(r"(?<![\w])(?P<label>" + _labels(["nota da questao", "nota final", "nota", "pontuacao", "conceito"]) +
                           r")(?![\w])[ \t]*(?:\*\*)?[ \t]*[:=][ \t]*(?:\*\*)?[ \t]*(?P<val>[^\n|]+?)" + _VALUE_END, re.I)
# anotacao entre parenteses: "(pontuacao: 0,5/1,0)", "(nota: 1,0)"
_GRADE_PAREN = re.compile(r"\([ \t]*(?:\*\*)?[ \t]*(?P<label>" + _labels(["pontuacao", "nota"]) +
                          r")[ \t]*(?:\*\*)?[ \t]*[:=][ \t]*(?P<val>[^)\n]+?)[ \t]*\)", re.I)

_EMPTY_VALUE = re.compile(r"^[\s\-–—_.?*\[\]()]*$")
_GRADE_VALUE_OK = re.compile(r"^(?:\d{1,3}(?:[.,]\d{1,2})?(?:\s*/\s*\d{1,3}(?:[.,]\d{1,2})?)?|[A-Ea-e][+-]?|zero|dez)\b")
_NAME_WORD = re.compile(r"^[A-Za-zÀ-ÿ][A-Za-zÀ-ÿ'.\-]*$")

NAME_STOPWORDS = {
    "da", "de", "do", "dos", "das", "e", "para", "com", "que", "por", "uma", "um", "nao", "sim",
    "nota", "notas", "prova", "provas", "aluno", "aluna", "alunos", "estudante", "questao", "questoes",
    "total", "nome", "data", "turma", "curso", "resposta", "respostas", "sem", "the", "and", "dos", "del",
    "ilegivel", "ausente", "branco", "rasurado", "pontuacao", "comentario", "geral", "final", "professor",
    "professora", "pagina", "item", "letra", "valor", "codigo", "pdf", "md", "txt", "jpg", "png",
}


def name_tokens(name: str) -> list[str]:
    """Partes significativas de um nome: 3+ letras, fora da lista de palavras comuns."""
    base = re.sub(r"\(.*?\)", " ", name)
    out = []
    for w in re.findall(r"[A-Za-zÀ-ÿ]+", base):
        if len(w) >= 3 and _fold(w) not in NAME_STOPWORDS and w not in out:
            out.append(w)
    return out


def _clean_name_value(v: str) -> str:
    return v.strip().strip("*_ ").strip()


def _is_placeholder(v: str) -> bool:
    s = v.strip()
    return not s or bool(_EMPTY_VALUE.match(s)) or s.startswith("[REDACTED")


def _looks_like_name(v: str) -> bool:
    s = _clean_name_value(v)
    if _is_placeholder(s) or "@" in s or len(s) > 120:
        return False
    words = re.findall(r"[^\s()]+", re.sub(r"\(.*?\)", " ", s))
    if not words:
        return False
    alpha = [w for w in words if _NAME_WORD.match(w)]
    if len(alpha) != len(words):
        return False
    folded = [_fold(w) for w in alpha]
    if all(f in NAME_STOPWORDS for f in folded):
        return False
    return any(len(w) >= 2 for w in alpha)


def detect_academic(text: str, view: str = "plain") -> list[Finding]:
    """Detecta campos academicos rotulados (nome, RA, nota) e anotacoes de pontuacao."""
    found: list[Finding] = []

    def add(kind: str, start: int, end: int, value: str) -> None:
        # apara espacos e marcacao nas bordas do valor
        while start < end and text[start] in " \t*_":
            start += 1
        while end > start and text[end - 1] in " \t*_":
            end -= 1
        if end <= start:
            return
        found.append(Finding(kind, start, end, fingerprint(text[start:end]), view, text[start:end]))

    for m in _NAME_FIELD.finditer(text):
        # An ambiguous "Nome" can introduce a course or system title.
        # Explicit student labels remain sensitive regardless of vocabulary.
        if (_fold(m["label"]) == "nome"
                and re.fullmatch(r"(?:banco|sistema|estrutura|modelo|rede|curso|gestao|analise|projeto) "
                             r"(?:de|da|do|das|dos) (?:dados|sistemas|software|informacao|redes|computadores)", _fold(m["val"].strip()))
                and not re.search(r"\b(?:alun[oa]|estudante|matricula|ra|prova)\b", _fold(text))):
            continue
        if _looks_like_name(m.group("val")):
            add("STUDENT_NAME", m.start("val"), m.end("val"), m.group("val"))
    for m in _ID_FIELD.finditer(text):
        v = m.group("val")
        if _is_placeholder(v):
            continue
        digits = re.sub(r"\D", "", v)
        if 6 <= len(digits) <= 12 and re.match(r"^[\d\s.\-/]+", v.strip()):
            dm = re.search(r"\d[\d\s.\-/]*\d|\d", v)
            add("ACADEMIC_ID", m.start("val") + dm.start(), m.start("val") + dm.end(), dm.group(0))
    grade_spans: list[tuple[int, int]] = []
    for rx in (_GRADE_FIELD, _GRADE_PAREN, _GRADE_INLINE):
        for m in rx.finditer(text):
            v = m.group("val")
            if _is_placeholder(v) or not _GRADE_VALUE_OK.match(v.strip().strip("*_")):
                continue
            label = _fold(m["label"])
            if label == "total" and re.match(
                    r"\d+(?:[.,]\d+)?\s+(?:pedidos?|produtos?|itens|unidades?|vendas?|acessos?|registros?|paginas?)\b",
                    _fold(v.strip())):
                continue
            if label in {"total", "pontuacao"} and re.match(
                    r"\d+(?:[.,]\d+)?\s+pontos?\s+(?:por|para|se|quando)\b", _fold(v.strip())):
                continue
            s, e = m.start("val"), m.end("val")
            if any(not (e <= a or s >= b) for a, b in grade_spans):
                continue
            grade_spans.append((s, e))
            add("STUDENT_GRADE", s, e, v)
    found.sort(key=lambda f: f.start)
    return found


# ---------------------------------------------------------------- RA isolado

_ACADEMIC_CONTEXT = re.compile(
    r"(?<![\w])(?:" + _labels(["registro academico", "matricula", "registro", "estudante", "aluno", "aluna", "prova",
                              "r.a.", "ra"]) + r")(?![\w])", re.I)
_ID_DIGITS = re.compile(r"(?<![\d.,/\-])\d{8,9}(?![\d]|[.,/\-]\d)")


def detect_academic_ids(text: str, view: str = "plain", filename: bool = False) -> list[Finding]:
    """RA de 8 a 9 digitos acompanhado de contexto academico (ou em nome de arquivo)."""
    out = []
    for m in _ID_DIGITS.finditer(text):
        if filename:
            ok = True
        else:
            window = text[max(0, m.start() - 40): m.start()]
            line_start = text.rfind("\n", 0, m.start()) + 1
            window = text[max(line_start, m.start() - 40): m.start()]
            ok = bool(_ACADEMIC_CONTEXT.search(window))
        if ok:
            out.append(Finding("ACADEMIC_ID_CONTEXT" if not filename else "ACADEMIC_ID", m.start(), m.end(),
                               fingerprint(m.group(0)), view, m.group(0)))
    return out


# ---------------------------------------------------------------- nomes de arquivo

_FILENAME_TOKEN = re.compile(r"(?<![\w/\\])(?:[\w.\-]+[/\\])*[\w\-.]+\.(?:pdf|md|txt|docx?|png|jpe?g|xlsx?|csv|odt)\b", re.I)
_FILE_STOP = NAME_STOPWORDS | {"scan", "scanned", "digitalizada", "copia", "copy", "corrigida", "corrigido",
                               "correcao", "gabarito", "avaliacao", "atividade", "trabalho", "parte", "pag",
                               "page", "img", "image", "foto", "frente", "verso", "doc", "documento", "file",
                               "relatorio", "lista", "notas", "turma", "v1", "v2", "final",
                               "release", "notes", "manual", "guide", "user", "installation",
                               "reference", "api", "documentation", "guia", "instalacao"}


def _basename(path: str) -> str:
    return re.split(r"[/\\]", path)[-1]


def filename_pii(path: str, tracked_names: tuple[str, ...] = (), tracked_ids: tuple[str, ...] = ()) -> list[str]:
    """Motivos pelos quais um nome de arquivo/caminho contem PII academica (lista vazia = limpo)."""
    base = _basename(path)
    stem = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", base)
    reasons = []
    if re.search(r"(?<!\d)\d{8,9}(?!\d)", stem):
        reasons.append("academic_id_in_filename")
    folded_stem = _fold(stem)
    for n in tracked_names:
        if len(_fold(n)) >= 3 and re.search(r"(?<![a-z])" + re.escape(_fold(n)) + r"(?![a-z])", folded_stem.replace("_", " ").replace("-", " ")):
            reasons.append("tracked_name_in_filename")
            break
    for i in tracked_ids:
        if i and i in re.sub(r"\D", "", stem):
            reasons.append("tracked_id_in_filename")
            break
    words = [w for w in re.split(r"[\s_.\-]+", stem) if w]
    alpha = [w for w in words if w.isalpha()]
    name_like = [w for w in alpha if len(w) >= 3 and _fold(w) not in _FILE_STOP]
    capitalized = [w for w in name_like if w[0].isupper()]
    if len(name_like) >= 2 and (len(capitalized) >= 2 or "academic_id_in_filename" in reasons):
        reasons.append("name_like_tokens_in_filename")
    return sorted(set(reasons))


def inspect_filename(path: str, **kw) -> dict:
    reasons = filename_pii(path, **kw)
    return {"path_fingerprint": fingerprint(path), "pii": bool(reasons), "reasons": reasons}


def find_filename_pii(text: str) -> list[tuple[int, int, str]]:
    """Localiza nomes de arquivo/caminhos com PII academica dentro de um texto."""
    out = []
    for m in _FILENAME_TOKEN.finditer(text):
        if filename_pii(m.group(0)):
            out.append((m.start(), m.end(), m.group(0)))
    return out


def sanitize_filename(path: str) -> str:
    """Troca partes com PII de um nome de arquivo por marcadores, preservando extensao."""
    if not filename_pii(path):
        return path
    prefix = path[: len(path) - len(_basename(path))]
    base = _basename(path)
    m = re.search(r"\.[A-Za-z0-9]{1,5}$", base)
    ext = m.group(0) if m else ""
    stem = base[: len(base) - len(ext)]
    parts = re.split(r"([\s_.\-]+)", stem)
    kept = []
    for p in parts:
        if not p or re.match(r"^[\s_.\-]+$", p):
            kept.append(p)
        elif re.fullmatch(r"\d{8,9}", p):
            kept.append("[REDACTED:ACADEMIC_ID]")
        elif p.isalpha() and len(p) >= 3 and _fold(p) not in _FILE_STOP:
            kept.append("[REDACTED:STUDENT_NAME]")
        else:
            kept.append(p)
    return prefix + "".join(kept) + ext


# ---------------------------------------------------------------- entidades academicas

def extract_academic_entities(text: str) -> list[dict]:
    """Extrai nomes e RAs de campos rotulados e RAs com contexto. Uso interno (registro da sessao)."""
    ents = []
    for f in detect_academic(text):
        if f.kind == "STUDENT_NAME":
            ents.append({"kind": "STUDENT_NAME", "value": _clean_name_value(f.value)})
        elif f.kind == "ACADEMIC_ID":
            ents.append({"kind": "ACADEMIC_ID", "value": re.sub(r"\D", "", f.value)})
    for f in detect_academic_ids(text):
        ents.append({"kind": "ACADEMIC_ID", "value": f.value})
    return ents


def filename_entities(path: str) -> list[dict]:
    base = _basename(path)
    stem = re.sub(r"\.[A-Za-z0-9]{1,5}$", "", base)
    if not filename_pii(path):
        return []
    ents = [{"kind": "ACADEMIC_ID", "value": d} for d in re.findall(r"(?<!\d)\d{8,9}(?!\d)", stem)]
    words = [w for w in re.split(r"[\s_.\-]+", stem) if w]
    names = [w for w in words if w.isalpha() and len(w) >= 3 and _fold(w) not in _FILE_STOP]
    if len(names) >= 2:
        ents.append({"kind": "STUDENT_NAME", "value": " ".join(names)})
    return ents


# ---------------------------------------------------------------- valores rastreados

def _encoded_forms(value: str) -> list[tuple[str, str]]:
    raw = value.encode("utf-8")
    forms = []
    for v in {value, value.lower(), value.upper(), _fold(value)}:
        b = v.encode("utf-8")
        forms.append(("base64", base64.b64encode(b).decode().rstrip("=")))
        forms.append(("base64url", base64.urlsafe_b64encode(b).decode().rstrip("=")))
        forms.append(("hex", b.hex()))
        q = quote(v, safe="")
        if q != v:
            forms.append(("url_encoded", q))
    forms.append(("hex", raw.hex().upper()))
    seen, out = set(), []
    for n, f in forms:
        if len(f) >= 4 and f not in seen:
            seen.add(f)
            out.append((n, f))
    return out


def _word_rx(value: str) -> re.Pattern:
    folded = _fold(value)
    body = r"\s+".join(_tol(w) for w in folded.split())
    return re.compile(r"(?<![0-9A-Za-zÀ-ÿ])" + body + r"(?![0-9A-Za-zÀ-ÿ])", re.I)


def find_tracked_value(text: str, value: str, numeric: bool = False) -> list[tuple[int, int, str]]:
    """Ocorrencias de um valor rastreado no texto claro: (inicio, fim, visao)."""
    if not value:
        return []
    if numeric:
        rx = re.compile(r"(?<!\d)" + r"[\s.\-_]?".join(re.escape(c) for c in value) + r"(?!\d)")
    else:
        if len(_fold(value).replace(" ", "")) < 3:
            return []
        rx = _word_rx(value)
    return [(m.start(), m.end(), "plain") for m in rx.finditer(text)]


def find_tracked_encoded(text: str, value: str) -> list[tuple[int, int, str]]:
    """Ocorrencias codificadas (base64/base64url/hex/URL) de um valor rastreado."""
    out = []
    taken: list[tuple[int, int]] = []
    for name, form in _encoded_forms(value):
        flags = re.I if name == "hex" else 0
        for m in re.finditer(re.escape(form), text, flags):
            s, e = m.start(), m.end()
            if any(not (e <= a or s >= b) for a, b in taken):
                continue
            taken.append((s, e))
            out.append((s, e, name))
    return out


def tracked_value_in(text: str, value: str, numeric: bool = False) -> str | None:
    """Visao em que o valor rastreado aparece (claro, codificado ou dentro de trecho decodificado)."""
    if find_tracked_value(text, value, numeric):
        return "plain"
    enc = find_tracked_encoded(text, value)
    if enc:
        return enc[0][2]
    target = _fold(value)
    for name, v in decoded_views(text):
        if find_tracked_value(v, value, numeric):
            return name
    return None


def redact_spans(text: str, spans: list[tuple[int, int, str]]) -> str:
    out, last = [], 0
    for s, e, marker in sorted(spans, key=lambda x: (x[0], -x[1])):
        if s < last:
            continue
        out.append(text[last:s])
        out.append(marker)
        last = e
    out.append(text[last:])
    return "".join(out)
