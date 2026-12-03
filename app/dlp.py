"""Bounded local detection and redaction for JSON-shaped gateway data."""
from collections import Counter
from dataclasses import dataclass, field
import re


DEFAULT_ACTIONS = {
    "api_key": "block", "bearer_credential": "block", "service_token": "block", "private_key": "block",
    "payment_card": "mask", "iban": "mask", "email": "mask", "phone": "mask",
}
HARD_BLOCK_CLASSES = frozenset({"soc_credential", "configured_credential", "scan_limit"})
REDACTED = "[REDACTED]"

# The largest upstream response is 256 KiB. Count decoded characters across
# keys and values, with separate limits for JSON traversal and match collection.
_MAX_CHARS = 262_144
_MAX_NODES = 16_384
_MAX_DEPTH = 32
_MAX_MATCHES = 4_096
_MAX_CANDIDATES = 2_048
_MAX_TOKEN = 4_096

_SOC = re.compile(r"(?:agk|opk|mlk)_[0-9a-f]{32}\.[A-Za-z0-9_-]{43}")
_PEM = re.compile(r"-----BEGIN ((?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?)-----")
_API_PREFIX = re.compile(r"(?<![A-Za-z0-9_])(?:sk-|(?:sk|rk)_(?:live|test)_|AIza|api[-_]key[-_])")
_SERVICE_PREFIX = re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_|github_pat_|xox[aboprs]-|svc[_-](?:token[_-])?)")
_JWT_PREFIX = re.compile(r"(?<![A-Za-z0-9_.-])eyJ")
_BEARER = re.compile(r"\bBearer[ \t]", re.ASCII | re.IGNORECASE)
_LABEL = re.compile(
    r"\b((?:x[-_])?api[-_ ](?:key|token)|client[-_ ]secret|(?:service|access|refresh|auth)[-_ ]token)"
    r"""['"]?[ \t]{0,16}[:=][ \t]{0,16}['"]?""", re.ASCII | re.IGNORECASE,
)
_TOKEN = re.compile(r"[A-Za-z0-9_./+=-]{1,4097}")
_JWT_RUN = re.compile(r"[A-Za-z0-9_.-]{1,4097}")
_JWT_PART = re.compile(r"[A-Za-z0-9_-]{8,4096}")
_API_FIELDS = frozenset({"api_key", "api_token", "x_api_key", "x_api_token", "client_secret"})
_SERVICE_FIELDS = frozenset({"service_token", "access_token", "refresh_token", "auth_token"})
_PHONE_FIELDS = frozenset({"phone", "phone_number", "telephone", "tel", "mobile", "mobile_number"})
_PHONE_LABEL = re.compile(r"\b(?:phone(?:[-_ ]number)?|telephone|tel|mobile(?:[-_ ]number)?)[ \t]{0,8}[:=]"
                          r"[ \t]{0,8}(\+?[0-9]{8,15})(?!\w|[.:-][0-9])", re.ASCII | re.IGNORECASE)
_BARE_PHONE = re.compile(r"\+?[0-9]{8,15}")
_DIGIT = re.compile(r"[0-9]")

# Each number alternative has bounded width and only disjoint digit/separator
# choices. Whole-word checks keep embedded identifiers outside the heuristics.
_CARD_START = re.compile(r"(?<![0-9A-Za-z_])(?=(?:[0-9][ -]?){12}[0-9])")
_CARD_RUN = re.compile(r"(?:[0-9][ -]?){12,18}[0-9]")
_PHONE_INTL = re.compile(r"(?<![\w+.-])\+[1-9](?:[ .-]?[0-9]){7,14}(?!\w|[ .-][0-9])")
_PHONE_PARENS = re.compile(
    r"(?<![\w+.-])(?:\+[1-9][0-9]{0,2}[ -]?)?\([0-9]{1,4}\)(?:[ -]?[0-9]){6,12}(?!\w|[ -][0-9])"
)
_PHONE_LOCAL = re.compile(r"(?<![\w+.-])[0-9]{2,4}([ .-])[0-9]{2,4}\1[0-9]{2,4}(?:\1[0-9]{2,4})?"
                          r"(?!\w|:[0-9])")
_DATE = re.compile(r"(?:(?:19|20)[0-9]{2}[ .-](?:0[1-9]|1[0-2])[ .-](?:0[1-9]|[12][0-9]|3[01])|"
                   r"(?:0[1-9]|[12][0-9]|3[01])[ .-](?:0[1-9]|[12][0-9]|3[01])[ .-](?:19|20)[0-9]{2})")
_IPV4_SHAPE = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}")
_AT_SIGN = re.compile("@")
_EMAIL_LOCAL = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.!#$%&'*+/=?^_`{|}~-")
_EMAIL_DOMAIN = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-")
_DOMAIN_LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")
_DOMAIN_SUFFIX = re.compile(r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{1,59})", re.ASCII | re.IGNORECASE)
_IBAN_START = re.compile(r"(?<![0-9A-Za-z_])[A-Za-z]{2}[0-9]{2}")

# ISO 13616 BBAN widths and types from the SWIFT IBAN Registry, release 103.
# https://www.swift.com/standards/data-standards/iban-international-bank-account-number
_IBAN_FORMATS = """
AD:4n4n12c AE:3n16n AL:8n16c AT:5n11n AZ:4a20c BA:3n3n8n2n BE:3n7n2n
BG:4a4n2n8c BH:4a14c BI:5n5n11n2n BR:8c5n10n1c1c BY:4c4n16c CH:5n12c CR:4n14n
CY:3n5n16c CZ:4n6n10n DE:8n10n DJ:5n5n11n2n DK:4n9n1n DO:4c20n EE:2n14n
EG:4n4n17n ES:4n4n1n1n10n FI:3n11n FK:2a12n FO:4n9n1n FR:5n5n11c2n GB:4a6n8n
GE:2a16n GI:4a15c GL:4n9n1n GR:3n4n16c GT:4c20c HN:4a20n HR:7n10n
HU:3n4n1n15n1n IE:4a6n8n IL:3n3n13n IQ:4a3n12n IS:4n2n6n10n IT:1a5n5n12c JO:4a4n18c
KW:4a22c KZ:3n13c LB:4n20c LC:4a24c LI:5n12c LT:5n11n LU:3n13c
LV:4a13c LY:3n3n15n MC:5n5n11c2n MD:2c18c ME:3n13n2n MK:3n10c2n MN:4n12n
MR:5n5n11n2n MT:4a5n18c MU:4a2n2n12n3n3a NI:4a20n NL:4a10n NO:4n6n1n OM:3n16c
PK:4a16c PL:8n16n PS:4a21c PT:4n4n11n2n QA:4a21c RO:4a16c RS:3n13n2n
RU:9n5n15c SA:2n18c SC:4a2n2n16n3a SD:2n12n SE:3n16n1n SI:5n8n2n SK:4n6n10n
SM:1a5n5n12c SO:4n3n12n ST:4n4n11n2n SV:4a20n TL:3n14n2n TN:2n3n13n2n TR:5n1n16c
UA:6n19c VA:3n15n VG:4a16n XK:4n10n2n YE:4a4n18c
"""
_BBAN_CHARS = {"n": "[0-9]", "a": "[A-Z]", "c": "[A-Z0-9]"}


def _iban_rules():
    rules = {}
    for specification in _IBAN_FORMATS.split():
        country, bban = specification.split(":")
        parts = [(int(width), _BBAN_CHARS[kind]) for width, kind in re.findall(r"(\d+)([nac])", bban)]
        pattern = "".join(f"{chars}{{{width}}}" for width, chars in parts)
        rules[country] = (4 + sum(width for width, _ in parts), re.compile(pattern))
    return rules


_IBAN_RULES = _iban_rules()


@dataclass(frozen=True)
class Inspection:
    value: object = field(repr=False)
    counts: dict[str, int]

    @property
    def categories(self) -> list[str]:
        return sorted(self.counts)


class _ScanLimit(ValueError):
    pass


def action_for(inspection: Inspection, actions) -> str:
    """Combine per-class actions without letting any rule override a hard block."""
    if not inspection.counts:
        return "clear"
    if HARD_BLOCK_CLASSES.intersection(inspection.counts):
        return "block"
    selected = {actions.get(category, DEFAULT_ACTIONS.get(category, "block")) for category in inspection.counts}
    if "block" in selected or selected - {"mask", "require_approval"}:
        return "block"
    return "require_approval" if "require_approval" in selected else "mask"


def _ascii_word(char):
    return bool(char) and char.isascii() and (char.isalnum() or char == "_")


def _card_valid(number):
    if not 13 <= len(number) <= 19 or number == number[0] * len(number):
        return False
    total = 0
    for offset, char in enumerate(reversed(number)):
        digit = ord(char) - ord("0")
        if offset % 2:
            digit *= 2
        total += digit - 9 if digit > 9 else digit
    return total % 10 == 0


def _card_spans(text, candidate):
    covered = 0
    for match in _CARD_START.finditer(text):
        start = match.start()
        if start < covered:
            continue
        candidate()
        run = _CARD_RUN.match(text, start)
        # Do not let a following spaced number hide an otherwise valid card.
        # Check only word boundaries in this fixed-width, at-most-19-digit run.
        for end in range(run.end(), start + 12, -1):
            if not "0" <= text[end - 1] <= "9" or _ascii_word(text[end:end + 1]):
                continue
            formatted = text[start:end]
            if " " in formatted and "-" in formatted:
                continue
            number = formatted.replace(" ", "").replace("-", "")
            if _card_valid(number):
                covered = end
                yield start, end
                break


def _iban_candidate(text, start, length):
    first = text[start:start + 4]
    end = start + 4
    if text[end:end + 1] != " ":
        return text[start:start + length], start + length
    groups = [first]
    for position in range(4, length, 4):
        if text[end:end + 1] != " ":
            return "", end
        width = min(4, length - position)
        groups.append(text[end + 1:end + 1 + width])
        end += 1 + width
    return "".join(groups), end


def _iban_valid(iban, length, bban_pattern):
    if len(iban) != length or not bban_pattern.fullmatch(iban[4:]):
        return False
    # Check digits assigned by ISO 7064 MOD 97-10 are 02 through 98.
    if not 2 <= int(iban[2:4]) <= 98:
        return False
    remainder = 0
    for char in iban[4:] + iban[:4]:
        if char.isdigit():
            remainder = (remainder * 10 + ord(char) - ord("0")) % 97
        else:
            remainder = (remainder * 100 + ord(char) - ord("A") + 10) % 97
    return remainder == 1


def _iban_spans(text, candidate_seen):
    for match in _IBAN_START.finditer(text):
        start = match.start()
        country = text[start:start + 2].upper()
        if country not in _IBAN_RULES:
            continue
        candidate_seen()
        length, pattern = _IBAN_RULES[country]
        candidate, end = _iban_candidate(text, start, length)
        if not candidate.isascii() or _ascii_word(text[end:end + 1]):
            continue
        if _iban_valid(candidate.upper(), length, pattern):
            yield start, end


def _emails(text, candidate):
    # Every @ has at most 64 characters inspected to the left and 253 to
    # the right. Domain validation is anchored and uses constant-width labels.
    for match in _AT_SIGN.finditer(text):
        candidate()
        at = match.start()
        start, end = at, at + 1
        while start > max(0, at - 65) and text[start - 1] in _EMAIL_LOCAL:
            start -= 1
        while end < min(len(text), at + 255) and text[end] in _EMAIL_DOMAIN:
            end += 1
        local, domain = text[start:at], text[at + 1:end].rstrip(".")
        end = at + 1 + len(domain)
        if (not local or len(local) > 64 or len(domain) > 253 or len(local) + len(domain) > 253
                or local.startswith(".") or local.endswith(".") or ".." in local
                or (start > 0 and text[start - 1].isalnum())
                or (end < len(text) and text[end].isalnum())):
            continue
        labels = domain.split(".")
        if len(labels) > 1 and _DOMAIN_SUFFIX.fullmatch(labels[-1]) and all(
                _DOMAIN_LABEL.fullmatch(label) for label in labels[:-1]):
            yield start, end


def _pem_spans(text):
    covered = 0
    for header in _PEM.finditer(text):
        if header.start() < covered:
            continue
        footer = f"-----END {header[1]}-----"
        end = text.find(footer, header.end())
        covered = end + len(footer) if end >= 0 else len(text)
        yield header.start(), covered
        if end < 0:
            break


def _token_end(text, start, minimum):
    match = _TOKEN.match(text, start)
    if match is None:
        return None
    if match.end() - start > _MAX_TOKEN:
        raise _ScanLimit
    # A period is accepted within credentials. Strip sentence punctuation at
    # the end unless the complete value is also an exact configured secret.
    end = start + len(match[0].rstrip("."))
    return end if end - start >= minimum else None


def _prefix_spans(text, pattern, minimum):
    covered = 0
    for prefix in pattern.finditer(text):
        if prefix.start() < covered:
            continue
        end = _token_end(text, prefix.end(), minimum)
        if end is not None:
            covered = end
            yield prefix.start(), end


def _jwt_spans(text, candidate):
    for prefix in _JWT_PREFIX.finditer(text):
        if candidate is not None:
            candidate()
        start = prefix.start()
        # The JWT alphabet excludes slashes and the other bearer separators.
        # Its prefix must start a run, so neighboring candidates never rescan it.
        match = _JWT_RUN.match(text, start)
        if match.end() - start > _MAX_TOKEN:
            raise _ScanLimit
        if match.end() - start < 24:
            continue
        token = match[0].rstrip(".")
        parts = token.split(".")
        if len(parts) == 3 and all(_JWT_PART.fullmatch(part) for part in parts):
            yield start, start + len(token)


def _bearer_spans(text):
    for match in _BEARER.finditer(text):
        start = match.end()
        while start < len(text) and text[start] in " \t":
            start += 1
        end = _token_end(text, start, 24)
        if end is not None:
            yield start, end


def _labelled_spans(text):
    for match in _LABEL.finditer(text):
        label = match[1].lower().replace("-", "_").replace(" ", "_")
        end = _token_end(text, match.end(), 16)
        if end is not None:
            yield match.end(), end, "api_key" if label in _API_FIELDS else "service_token"


def _phone_spans(text):
    for pattern in (_PHONE_INTL, _PHONE_PARENS, _PHONE_LOCAL):
        for match in pattern.finditer(text):
            value = match[0]
            digits = sum("0" <= char <= "9" for char in value)
            maximum = 15 if value.startswith("+") else 11
            if 8 <= digits <= maximum and not _DATE.fullmatch(value) and not _IPV4_SHAPE.fullmatch(value):
                yield match.span()
    if ":" in text or "=" in text:
        for match in _PHONE_LABEL.finditer(text):
            yield match.span(1)


def _exact_secret_spans(text, secret):
    start = text.find(secret)
    while start >= 0:
        end = start + len(secret)
        yield start, end
        start = text.find(secret, end)


def _secret_spans(text, candidate=None):
    if len(text) >= 80:
        for match in _SOC.finditer(text):
            yield *match.span(), "soc_credential"
    if "PRIVATE KEY" in text:
        for start, end in _pem_spans(text):
            yield start, end, "private_key"
    if len(text) < 19:
        return
    for pattern, minimum, category in ((_API_PREFIX, 16, "api_key"), (_SERVICE_PREFIX, 16, "service_token")):
        for start, end in _prefix_spans(text, pattern, minimum):
            yield start, end, category
    if "eyJ" in text:
        for start, end in _jwt_spans(text, candidate):
            yield start, end, "service_token"
    for start, end in _bearer_spans(text):
        yield start, end, "bearer_credential"
    if "=" in text or ":" in text:
        yield from _labelled_spans(text)


def _pii_spans(text, candidate):
    if "@" in text:
        for start, end in _emails(text, candidate):
            yield start, end, "email"
    if len(text) < 8 or not _DIGIT.search(text):
        return
    if len(text) >= 13:
        for start, end in _card_spans(text, candidate):
            yield start, end, "payment_card"
    if len(text) >= 15:
        for start, end in _iban_spans(text, candidate):
            yield start, end, "iban"
    if any(mark in text for mark in ("+", "-", " ", ".", "(", ":", "=")):
        for start, end in _phone_spans(text):
            yield start, end, "phone"


def _mask(text, spans):
    if not spans:
        return text
    merged = []
    for start, end, _ in spans:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    parts = []
    cursor = 0
    for start, end in merged:
        parts.extend((text[cursor:start], REDACTED))
        cursor = end
    parts.append(text[cursor:])
    return "".join(parts)


def credential_shaped(value: str) -> bool:
    """Reject credential-shaped identifiers before they become routing keys."""
    try:
        return next(_secret_spans(value), None) is not None
    except _ScanLimit:
        return True


class _Scanner:
    def __init__(self, secrets):
        self.secrets = secrets
        self.counts = Counter()
        self.nodes = self.chars = self.matches = self.candidates = 0

    def _count(self, category):
        self.matches += 1
        if self.matches > _MAX_MATCHES:
            raise _ScanLimit
        self.counts[category] += 1

    def _candidate_seen(self):
        self.candidates += 1
        if self.candidates > _MAX_CANDIDATES:
            raise _ScanLimit

    def _scan_text(self, text, field_category):
        self.chars += len(text)
        if self.chars > _MAX_CHARS:
            raise _ScanLimit
        spans = set()

        def add(start, end, category):
            interval = (start, end, category)
            if interval not in spans:
                self._count(category)
                spans.add(interval)

        for start, end, category in _secret_spans(text, self._candidate_seen):
            add(start, end, category)
        for start, end, category in _pii_spans(text, self._candidate_seen):
            add(start, end, category)
        for secret in self.secrets:
            for start, end in _exact_secret_spans(text, secret):
                add(start, end, "configured_credential")
        if field_category == "phone":
            if _BARE_PHONE.fullmatch(text):
                add(0, len(text), "phone")
        elif field_category is not None:
            end = _token_end(text, 0, 16)
            if end == len(text):
                add(0, end, field_category)
        ordered = sorted(spans)
        class_ends = {}
        for start, end, category in ordered:
            previous_end = class_ends.get(category, 0)
            if start < previous_end:
                self.counts[category] -= 1
            class_ends[category] = max(end, previous_end)
        return _mask(text, ordered)

    def _visit(self, value, depth, field_category=None):
        self.nodes += 1
        if self.nodes > _MAX_NODES or depth > _MAX_DEPTH:
            raise _ScanLimit
        if isinstance(value, str):
            return self._scan_text(value, field_category)
        if isinstance(value, dict):
            masked = {}
            for key, item in value.items():
                if not isinstance(key, str):
                    raise _ScanLimit
                safe_key = self._visit(key, depth + 1)
                if safe_key in masked:
                    raise _ScanLimit
                category = None
                if len(key) <= 32:
                    label = key.lower().replace("-", "_").replace(" ", "_")
                    if label in _API_FIELDS:
                        category = "api_key"
                    elif label in _SERVICE_FIELDS:
                        category = "service_token"
                    elif label in _PHONE_FIELDS:
                        category = "phone"
                masked[safe_key] = self._visit(item, depth + 1, category)
            return masked
        if isinstance(value, (list, tuple)):
            items = [self._visit(item, depth + 1) for item in value]
            return tuple(items) if isinstance(value, tuple) else items
        if type(value) is int and 10**12 <= value < 10**19 and _card_valid(str(value)):
            self._count("payment_card")
            return REDACTED
        if field_category == "phone" and type(value) is int and 10**7 <= value < 10**15:
            self._count("phone")
            return REDACTED
        if value is None or type(value) in {int, float, bool}:
            return value
        raise _ScanLimit


def inspect(value, *, known_secrets=(), leased_secrets=()) -> Inspection:
    """Return only the sanitized value and per-class counts; never match spans."""
    secrets = tuple(dict.fromkeys(secret for secret in (*known_secrets, *leased_secrets) if secret))
    scanner = _Scanner(secrets)
    try:
        masked = scanner._visit(value, 0)
    except _ScanLimit:
        scanner.counts["scan_limit"] += 1
        masked = None
    return Inspection(masked, dict(scanner.counts))
