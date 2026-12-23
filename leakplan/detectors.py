"""Secret patterns with provider names. Kept deliberately specific to limit noise."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Detector:
    id: str
    provider: str
    pattern: re.Pattern
    group: int = 0
    min_entropy: float = 0.0


def _rx(p: str, flags: int = 0) -> re.Pattern:
    return re.compile(p, flags)


DETECTORS: list[Detector] = [
    Detector("aws-access-key-id", "AWS", _rx(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), 1),
    Detector("aws-secret-key", "AWS",
             _rx(r"(?i)aws_?secret_?access_?key\s*[:=]\s*[\"']?([A-Za-z0-9/+=]{40})\b"), 1, 3.5),
    Detector("github-token", "GitHub", _rx(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b"), 1),
    Detector("github-fine-grained", "GitHub", _rx(r"\b(github_pat_[A-Za-z0-9_]{82})\b"), 1),
    Detector("slack-token", "Slack", _rx(r"\b(xox[baprs]-[0-9A-Za-z-]{10,72})\b"), 1),
    Detector("stripe-live-key", "Stripe", _rx(r"\b((?:sk|rk)_live_[0-9A-Za-z]{24,99})\b"), 1),
    Detector("google-api-key", "Google Cloud", _rx(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), 1),
    Detector("anthropic-key", "Anthropic", _rx(r"\b(sk-ant-[A-Za-z0-9_\-]{20,})\b"), 1),
    Detector("openai-key", "OpenAI", _rx(r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,})\b"), 1),
    Detector("sendgrid-key", "SendGrid", _rx(r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b"), 1),
    Detector("private-key", "Private key", _rx(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----)"), 1),
    Detector("db-url-password", "Database",
             _rx(r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/@]+:([^@\s]{6,})@[^\s\"']+)"), 1, 2.5),
]

# Documentation placeholders that look real but are published examples.
KNOWN_EXAMPLES = {
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
}
_PLACEHOLDER = re.compile(r"(?i)(example|dummy|placeholder|changeme|your[_-]?key|xxxx|<[^>]+>|\$\{)")


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in counts.values())


@dataclass(frozen=True)
class Match:
    detector: Detector
    value: str


KEY_BODY = re.compile(r"^\s*[A-Za-z0-9+/=]{20,}\s*$")
PRIVATE_KEY = next(d for d in DETECTORS if d.id == "private-key")


def private_key_header(line: str) -> str | None:
    """A header line that starts a key block (not one quoted inside prose or a table)."""
    m = PRIVATE_KEY.pattern.match(line.strip().strip("\"'"))
    return m.group(1) if m else None


def scan_line(line: str) -> list[Match]:
    """Single-line detectors. Private keys need two lines and are handled by the caller."""
    out = []
    for d in DETECTORS:
        if d is PRIVATE_KEY:
            continue
        for m in d.pattern.finditer(line):
            value = m.group(d.group)
            check = m.group(2) if d.id == "db-url-password" else value
            if value in KNOWN_EXAMPLES or _PLACEHOLDER.search(check):
                continue
            if d.min_entropy and entropy(check) < d.min_entropy:
                continue
            out.append(Match(d, value))
    return out


_DBURL = re.compile(r"^([a-z+]+://[^:/@]+:)([^@]+)(@[^/:]+)")


def mask(value: str) -> str:
    if value.startswith("-----BEGIN"):
        kind = value[len("-----BEGIN "):].split(" PRIVATE KEY")[0].strip() or "generic"
        return f"private key block ({kind})"
    m = _DBURL.match(value)
    if m:
        return m.group(1) + "****" + m.group(3)
    if len(value) <= 12:
        return value[:2] + "…" + "*" * 4
    return value[:6] + "…" + value[-4:]
