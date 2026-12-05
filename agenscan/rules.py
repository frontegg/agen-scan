"""Open detection rules. Deterministic, local, no model.

Every rule uses a linear-time pattern. A match never leaves this module as
clear text: callers get a mask and a keyed hash.
"""
from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Callable, Iterator, Optional

MAX_SCAN_CHARS = 1_000_000

CRITICAL, HIGH, MEDIUM, LOW = "critical", "high", "medium", "low"
SEVERITIES = (CRITICAL, HIGH, MEDIUM, LOW)

# Categories shared by the rules and the model labels.
CREDENTIALS = "credentials"
PERSONAL_DATA = "personal_data"
FINANCIAL_DATA = "financial_data"
SOURCE_CODE = "source_code"

# Every category of the model labels. `credentials` comes from the rules only.
CATEGORIES = (
    CREDENTIALS, SOURCE_CODE, "customer_data", PERSONAL_DATA, FINANCIAL_DATA,
    "legal_contracts", "hr_data", "health_data", "strategy_mna", "security_internals",
)


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    title: str
    pattern: re.Pattern
    validator: Optional[Callable[[re.Match], bool]] = None
    group: int = 0


@dataclass(frozen=True)
class Match:
    rule_id: str
    category: str
    severity: str
    mask: str
    value_hash: str


def luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def card_ok(digits: str) -> bool:
    """Length and issuer prefix of the main card networks, then the Luhn check."""
    n = len(digits)
    if len(set(digits)) < 2:
        return False
    two, four = int(digits[:2]), int(digits[:4])
    if digits[0] == "4":
        ok = n in (13, 16, 19)
    elif 51 <= two <= 55 or 2221 <= four <= 2720:
        ok = n == 16
    elif two in (34, 37):
        ok = n == 15
    elif four == 6011 or two == 65:
        ok = n in (16, 19)
    else:
        ok = False
    return ok and luhn_ok(digits)


def _card_ok(m: re.Match) -> bool:
    return card_ok(re.sub(r"[ -]", "", m.group(0)))


def iban_ok(value: str) -> bool:
    v = value.replace(" ", "").upper()
    if not 15 <= len(v) <= 34:
        return False
    rearranged = v[4:] + v[:4]
    num = "".join(str(int(c, 36)) for c in rearranged)
    return int(num) % 97 == 1


def israeli_id_ok(digits: str) -> bool:
    if len(digits) != 9 or len(set(digits)) == 1:
        return False
    total = 0
    for i, ch in enumerate(digits):
        d = (ord(ch) - 48) * (1 + i % 2)
        total += d - 9 if d > 9 else d
    return total % 10 == 0


_PLACEHOLDER = re.compile(
    r"(?i)^(x{4,}|\*{4,}|\.{3,}|<.*>|\$\{.*\}|\{\{.*\}\}|your[_-]?.*|example.*|changeme|"
    r"redacted|password|secret|token|none|null|true|false|undefined|process\.env.*|os\.environ.*)$"
)


def _assignment_ok(m: re.Match) -> bool:
    value = m.group(2)
    if _PLACEHOLDER.match(value):
        return False
    has_alpha = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    return has_alpha and has_digit and len(set(value)) >= 6


def _rule(id, category, severity, title, pattern, validator=None, group=0, flags=0):
    return Rule(id, category, severity, title, re.compile(pattern, flags), validator, group)


RULES: tuple[Rule, ...] = (
    _rule("private_key", CREDENTIALS, CRITICAL, "Private key block",
          r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"),
    _rule("aws_access_key", CREDENTIALS, CRITICAL, "AWS access key ID",
          r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    _rule("github_token", CREDENTIALS, CRITICAL, "GitHub token",
          r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
    _rule("slack_token", CREDENTIALS, CRITICAL, "Slack token",
          r"\bxox[abprs]-[A-Za-z0-9-]{10,255}"),
    _rule("anthropic_key", CREDENTIALS, CRITICAL, "Anthropic API key",
          r"\bsk-ant-[A-Za-z0-9_-]{20,255}"),
    _rule("openai_key", CREDENTIALS, CRITICAL, "OpenAI API key",
          r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,255}"),
    _rule("google_api_key", CREDENTIALS, HIGH, "Google API key",
          r"\bAIza[0-9A-Za-z_-]{35}\b"),
    _rule("stripe_key", CREDENTIALS, CRITICAL, "Stripe live key",
          r"\b[sr]k_live_[0-9a-zA-Z]{20,255}\b"),
    _rule("jwt", CREDENTIALS, HIGH, "JSON Web Token",
          r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}"),
    _rule("connection_string", CREDENTIALS, CRITICAL, "Connection string with password",
          r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://"
          r"[^\s:@/]{1,128}:[^\s@/]{3,256}@[^\s/]{3,256}"),
    _rule("secret_assignment", CREDENTIALS, MEDIUM, "Password or secret in an assignment",
          r"(?i)\b(pass(?:word|wd)?|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"
          r"\b[\"']?\s{0,3}[:=]\s{0,3}[\"']?([^\s\"',;]{8,128})",
          _assignment_ok, group=2),
    _rule("credit_card", FINANCIAL_DATA, HIGH, "Payment card number",
          r"(?<![\w.+-])(?:\d{13,19}|\d{4}(?:[ -]\d{4}){3}|\d{4}[ -]\d{6}[ -]\d{5})(?![\w+-]|\.\d)", _card_ok),
    _rule("iban", FINANCIAL_DATA, MEDIUM, "IBAN",
          r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b",
          lambda m: iban_ok(m.group(0))),
    _rule("us_ssn", PERSONAL_DATA, HIGH, "US Social Security number",
          r"(?<![\d-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])"),
    _rule("israeli_id", PERSONAL_DATA, HIGH, "Israeli ID number (with context word)",
          r"(?i)(?:\bID(?: number| no\.?)?|\bteudat zehut|ת\.?ז\.?|תעודת זהות)\D{0,20}(\d{9})(?!\d)",
          lambda m: israeli_id_ok(m.group(1)), group=1),
)

_EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,4}\b")
BULK_EMAIL_THRESHOLD = 10

_CODE_LINE = re.compile(
    r"^\s*(?:def |class |import |from \S+ import |function |const |let |var |public |private |"
    r"#include|package |using |SELECT |INSERT |UPDATE |CREATE TABLE|if \(|for \(|while \(|return |\}\s*$|\{\s*$)",
    re.IGNORECASE,
)
CODE_LINES_THRESHOLD = 8


_PLACEHOLDER = re.compile(r"(?i)your|example|sample|dummy|placeholder|changeme|redacted|x{4,}|\*{3,}|\.{3}|<|\{|\$|0{6,}")


def is_placeholder(value: str) -> bool:
    """A documentation value such as `xoxb-your-token`, not a real secret."""
    return bool(_PLACEHOLDER.search(value)) or len(set(value)) < 6


class Scanner:
    """Runs the rules over text. The key for value hashes lives only in memory."""

    def __init__(self, key: bytes):
        self._key = key
        self.truncated = 0
        self.placeholders = 0

    def _hash(self, value: str) -> str:
        return hmac.new(self._key, value.encode("utf-8", "replace"), hashlib.sha256).hexdigest()[:16]

    @staticmethod
    def mask(value: str) -> str:
        """A mask that shows the type of a value, never enough to rebuild it."""
        v = value.strip()
        if len(v) <= 8:
            return "*" * len(v)
        return f"{v[:2]}{'*' * 6}{v[-2:]} (len {len(v)})"

    def scan(self, text: str) -> Iterator[Match]:
        if not text:
            return
        if len(text) > MAX_SCAN_CHARS:
            text = text[:MAX_SCAN_CHARS]
            self.truncated += 1
        for rule in RULES:
            for m in rule.pattern.finditer(text):
                if rule.validator and not rule.validator(m):
                    continue
                value = m.group(rule.group)
                if rule.category == CREDENTIALS and rule.id != "private_key" and is_placeholder(value):
                    self.placeholders += 1
                    continue
                yield Match(rule.id, rule.category, rule.severity, self.mask(value), self._hash(value))
        emails = {e.lower() for e in _EMAIL.findall(text)}
        if len(emails) >= BULK_EMAIL_THRESHOLD:
            joined = ",".join(sorted(emails))
            yield Match("bulk_email_addresses", PERSONAL_DATA, MEDIUM,
                        f"{len(emails)} distinct email addresses", self._hash(joined))

    def spans(self, text: str) -> list[tuple[int, int, Rule]]:
        """Where each rule matched: (start, end, rule). For the forensic pages only: they hold clear text."""
        out = []
        for rule in RULES:
            for m in rule.pattern.finditer(text[:MAX_SCAN_CHARS]):
                if rule.validator and not rule.validator(m):
                    continue
                if rule.category == CREDENTIALS and rule.id != "private_key" and is_placeholder(m.group(rule.group)):
                    continue
                if True:
                    out.append((m.start(rule.group), m.end(rule.group), rule))
        return sorted(out, key=lambda s: (s[0], -s[1]))

    def bulk_emails(self, text: str) -> int:
        """The count of distinct email addresses, or 0 when it is under the bulk threshold."""
        emails = {e.lower() for e in _EMAIL.findall(text[:MAX_SCAN_CHARS])}
        return len(emails) if len(emails) >= BULK_EMAIL_THRESHOLD else 0

    def looks_like_code(self, text: str) -> bool:
        if not text:
            return False
        hits = 0
        for line in text[:200_000].splitlines():
            if _CODE_LINE.match(line):
                hits += 1
                if hits >= CODE_LINES_THRESHOLD:
                    return True
        return False


RULE_TITLES = {r.id: r.title for r in RULES}
RULE_TITLES["bulk_email_addresses"] = "Many email addresses in one message"
RULE_TITLES["source_code_block"] = "Source code sent to the assistant"
