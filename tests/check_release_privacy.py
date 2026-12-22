"""Check a detached release directory. Print only categories and relative paths."""
import argparse
import os
from pathlib import Path
import re
import stat

CORE = {"README.md", "LICENSE", ".gitignore", "tests/fixtures/scenarios.json",
        "tests/run_suite.py", "tests/check_release_privacy.py"}
CORE.update(f"src/esaa_dlp/{name}.py" for name in (
    "__init__", "__main__", "audit", "boundary", "detectors", "harness",
    "intentions", "output_guard", "pdf_guard"))
TESTS = {f"tests/test_{name}.py" for name in (
    "academic_detectors", "academic_tracking", "boundary", "detectors",
    "hotfix_qid", "intentions", "output_audit", "pdf_guard", "scenarios",
    "release_privacy", "audit_privacy", "context_privacy", "academic_privacy",
    "pdf_authorization", "pdf_scenarios", "reproduction", "leak_oracle",
    "intention_contracts", "private_key_redaction", "log_integrity",
    "tool_outcomes", "benign_preservation", "temp_cleanup", "cross_surface_policy")}
ALLOWED = CORE | TESTS | {"docs/dlp-spec.md", "docs/evaluation.md", "docs/limitations.md",
                           "tests/results/RESULTS.md", "tests/results/results.json",
                           "tests/leak_oracle.py"}
DIRS = {str(p) for f in ALLOWED for p in Path(f).parents}
RULES = {
    "local-path": r"(?i)(?:/(?:home|workspace|tmp|Users)/|[a-z]:/[U]sers/|[f]ile://)",
    "identity": r'(?i)(?:user_?name|lastModifiedBy|creator|login)["\x27 ]*[:=]>?\s*["\x27]?[\w.-]+|<(?:\w+:)?(?:creator|lastModifiedBy)>\w',
    "institution": r"(?i)\b(?:[f]aculdade|[u]niversidade|[i]nstituto federal|[e]scola|[f]atec|[e]tec|[c]eeteps|[c]entro paula souza|[u]sjt)\b|\.edu\.br\b",
    "private-material": r"(?i)prova_\d{3}\.(?:pdf|md)|provas[-]testadas|rascunho[-_ ]?v\d",
    "credential": r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|\b(?:sk-|gh[pousr]_|github_pat_|AKIA|ASIA|xox[abprs]-|AIza|glpat-|ya29\.|eyJ)[\w./+=-]{10,}",
    "assigned": r"""(?i)\b(?:password|passwd|senha|secret|api[_-]?key|token)\b["']?\s*[:=]\s*["']?([\w@#./+-]{8,})""",
    "bearer": r"(?i)\bBearer\s+([\w./+=-]{12,})",
    "email": r"[\w.+%-]+@[\w.-]+\.[a-zA-Z]{2,}",
}
# Exact public examples only, never exempt a whole test file or a token prefix.
SYNTHETIC = {
    "sk-FAKE1234567890abcdefghij", "sk-FAKEsecond0987654321zyxwvut",
    "AKIAFAKEFAKEFAKE1234", "ghp_FAKEFAKEFAKEFAKEFAKE1234",
    "xoxb-FAKE-0000000000-abcdefghij", "Ficticia#2026", "abcdef1234567890XYZfake",
    "eyJhbGciOiJIUzI1NiJ9.eyJmYWtlIjoxfQ.assinaturafake"
}


def inspect_text(name, text):
    text = text.replace(chr(92), "/")
    text = re.sub(r"\[REDACTED:[a-z_]+:[a-f0-9]{12}\]", "", text)
    for category, pattern in RULES.items():
        for match in re.finditer(pattern, text):
            value = (match.group(1) if match.lastindex else match.group()).rstrip(".")
            if category == "email" and value.lower().split("@")[-1] in {"example.org", "example.com"}:
                continue
            if name.startswith("tests/") and value in SYNTHETIC:
                continue
            yield category, name
            break


def check(root):
    """Never descend into unlisted directories, links or special files."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        return [("invalid-root", ".")]
    found, issues = set(), []

    def visit(directory):
        try:
            entries = list(os.scandir(directory))
        except OSError:
            issues.append(("unreadable", str(directory.relative_to(root))))
            return
        for entry in entries:
            path = Path(entry.path)
            name = path.relative_to(root).as_posix()
            try:
                meta = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(meta.st_mode) and name in DIRS:
                    visit(path)
                elif not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
                    issues.append(("unsafe-entry", name))
                elif name not in ALLOWED:
                    issues.append(("unlisted", name))
                else:
                    found.add(name)
                    content = path.read_text(encoding="utf-8")
                    if "\x00" in content:
                        issues.append(("binary", name))
                    issues.extend(inspect_text(name, content))
            except (OSError, UnicodeError):
                issues.append(("unreadable", name))
    visit(root)
    issues.extend(("missing", name) for name in CORE - found)
    return sorted(issues)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    issues = check(parser.parse_args().candidate)
    for category, name in issues:
        print(category, ascii(name))
    return int(bool(issues))


if __name__ == "__main__":
    raise SystemExit(main())
