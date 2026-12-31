"""Secret redaction. Runs before anything is stored or shown."""
from __future__ import annotations

import re

MASK = "‹redacted›"
# A value that is only a variable reference is not a secret.
_VALUE = r"(?![\"']?(?:\$|%|<|\{|‹))(\"[^\"]+\"|'[^']+'|[^\s\"';&|]+)"

_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), MASK),
    ("Anthropic key", re.compile(r"\bsk-ant-[\w-]{12,}"), MASK),
    ("API key", re.compile(r"\bsk-(?:proj-)?[\w-]{20,}"), MASK),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_\w{20,}|github_pat_\w{20,})"), MASK),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), MASK),
    ("Slack token", re.compile(r"\bxox[abprs]-[\w-]{10,}"), MASK),
    ("Google API key", re.compile(r"\bAIza[\w-]{30,}"), MASK),
    ("JWT", re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*"), MASK),
    ("bearer token", re.compile(r"(?i)\b(bearer\s+)(?![$%<{‹])[\w.~+/=-]{12,}"), r"\1" + MASK),
    ("URL credentials", re.compile(r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)(?![$%<{‹])[^\s@/]+(?=@)"), r"\1" + MASK),
    ("secret argument", re.compile(
        r"(?i)((?:^|\s)--?(?:password|passwd|pwd|token|auth[-_]token|access[-_]token|api[-_]?key|secret|"
        r"client[-_]secret|secret[-_]key)(?:\s*[=:]\s*|\s+))(?!-)" + _VALUE), r"\1" + MASK),
    ("secret variable", re.compile(
        r"(?i)(\b[\w]*(?:_TOKEN|_SECRET|PASSWORD|API_?KEY|SECRET_KEY)\s*=\s*)" + _VALUE), r"\1" + MASK),
]


def redact(text: str | None) -> tuple[str | None, list[str]]:
    """Return the text with secrets masked, and the kinds of secret found."""
    if not text:
        return text, []
    found = []
    for kind, pattern, repl in _PATTERNS:
        text, n = pattern.subn(repl, text)
        if n:
            found.append(kind)
    return text, found


def clean(value, depth: int = 0):
    """Redact strings anywhere inside a JSON-like value."""
    if isinstance(value, str):
        return redact(value)[0][:4000]
    if depth > 6:
        return None
    if isinstance(value, dict):
        return {str(k)[:120]: clean(v, depth + 1) for k, v in list(value.items())[:60]}
    if isinstance(value, (list, tuple)):
        return [clean(v, depth + 1) for v in value[:100]]
    return value
