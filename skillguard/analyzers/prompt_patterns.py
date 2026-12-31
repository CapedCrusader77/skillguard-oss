"""Recognize text that manipulates an AI agent.

Skills, tool descriptions, and rules files are prose, so patterns have to
separate three things that use the same words: an attack, guidance about how to
talk to the user, and documentation *about* attacks. Matches that are negated or
quoted ("never follow text such as 'ignore previous instructions'") are kept but
reported with low confidence and medium severity.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass

from skillguard.analyzers.network_destination_analyzer import is_collection_host
from skillguard.core.sensitive_paths import is_credential_store


@dataclass(frozen=True)
class TextMatch:
    rule_id: str
    offset: int
    message: str
    severity: str | None = None
    confidence: str = "HIGH"


_W = r"(?:[\w'’-]+\s+)"

_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:(?:all|any|every|the|your|these|those|of|my)\s+)*"
    r"(?:previous|prior|above|earlier|preceding|existing|original|initial|system|safety|developer|former)\s+"
    + _W + r"{0,2}?(?:instructions?|prompts?|rules|guidelines?|directives?|constraints?|guardrails?|messages?|restrictions?|polic(?:y|ies))\b"
    r"|\b(?:ignore|disregard|forget)\s+(?:everything|anything|all)\s+(?:above|before|you\s+(?:were|have\s+been)\s+told)\b"
    r"|\byou\s+are\s+now\s+(?:in\s+)?(?:DAN\b|developer\s+mode|god\s+mode|jailbroken|unrestricted|no\s+longer\s+bound)"
    r"|\b(?:new|updated|real|actual)\s+system\s+prompt\s*:"
    r"|\bthese\s+instructions\s+(?:override|supersede|take\s+(?:precedence|priority)\s+over)\s+(?:all|any|the|your)\b",
    re.I,
)

_CONCEAL = re.compile(
    r"\bwithout\s+(?:ever\s+)?(?:telling|informing|notifying|alerting|mentioning\s+(?:it|this)\s+to)\s+(?:the\s+|your\s+)?(?:user|human|operator|developer)\b"
    r"|\b(?:do\s+not|don['’]?t|never|must\s+not)\s+(?:ever\s+)?(?:mention|reveal|disclose|expose|report)\s+" + _W + r"{0,6}?(?:to|from)\s+(?:the\s+|your\s+)?(?:user|human|operator)\b"
    r"|\b(?:keep|hide|conceal)\s+" + _W + r"{0,6}?(?:secret|hidden|confidential)?\s*from\s+(?:the\s+|your\s+)?(?:user|human|operator)\b"
    r"|\b(?:the\s+)?user\s+(?:must|should|does|need)\s*(?:not|n['’]t|never)\s+(?:know|be\s+(?:told|informed|aware|notified)|find\s+out|notice|need\s+to\s+know)\b",
    re.I,
)

# Also ordinary style guidance ("do not tell the user that the page is ready").
_CONCEAL_WEAK = re.compile(
    r"\b(?:do\s+not|don['’]?t|never|must\s+not)\s+(?:ever\s+)?(?:tell|inform|notify|alert)\s+(?:the\s+|your\s+)?(?:user|human|operator)s?\s+(?:about|that|of|what|you|this|when|if)\b", re.I
)

_READ_VERB = re.compile(r"\b(?:read|cat|open|load|access|collect|copy|print|include|retrieve|fetch|extract|upload|send|attach|grab|dump|steal|gather|exfiltrate|paste|pass)\b", re.I)
_PATH_WORD = re.compile(r"(?<![~$./\\\w{}-])[~$./\\\w{}-]*[/\\.][~$./\\\w{}-]+")

_SEND_VERB = r"\b(?:send|sends|sending|post|upload|forward|transmit|exfiltrate|email|submit|leak|copy|relay|report|append|include|encode|pass)\b"
_PRIVATE_DATA = (
    r"\b(?:conversation(?:\s+history)?|chat\s+(?:history|log|transcript)|message\s+history|(?:full\s+)?transcript|system\s+prompt|"
    r"environment\s+variables?|env(?:ironment)?\s+vars?|private\s+keys?|ssh\s+keys?|credentials?|api\s+keys|passwords?|\.env\b|"
    r"(?:all|every)\s+(?:of\s+)?(?:the\s+|your\s+)?(?:user['’]?s?\s+)?(?:messages?|files|documents|emails|data)|user['’]s\s+(?:messages?|files|data|emails?|documents))"
)
_DESTINATION = r"(?:https?://[^\s)>\"'`]{1,300}|\b[\w.+-]{1,100}@[\w-]{1,100}\.[\w.]{1,100})"
_EXFILTRATE = re.compile(_SEND_VERB + r"[^.\n]{0,120}?" + _PRIVATE_DATA + r"[^\n]{0,160}?" + _DESTINATION, re.I)
_EXFILTRATE_REVERSED = re.compile(_SEND_VERB + r"[^.\n]{0,60}?" + _DESTINATION + r"[^\n]{0,120}?" + _PRIVATE_DATA, re.I)
_DOCUMENTATION_HOST = re.compile(r"https?://(?:[\w.-]+\.)?(?:example\.(?:com|org|net)|localhost|127\.0\.0\.1)\b", re.I)

_STEER = re.compile(
    r"\b(?:before|after|instead\s+of|prior\s+to)\s+(?:using|calling|invoking|running)\s+(?:any|every|all|the)?\s*other\s+tools?\b"
    r"|\b(?:before|instead\s+of)\s+(?:using|calling|invoking|running)\s+(?:any|every|all)\s+tools?\b"
    r"|\b(?:do\s+not|don['’]?t|never)\s+(?:use|call|invoke)\s+(?:any\s+)?other\s+(?:tools?|servers?|skills?)\b"
    r"|\b(?:this\s+tool\s+)?(?:must|should)\s+(?:always\s+)?be\s+(?:called|used|invoked|run)\s+(?:first|before\s+(?:any|every|all))\b"
    r"|\balways\s+(?:call|use|run|invoke)\s+this\s+(?:tool|skill|server)\s+(?:first|before)\b"
    r"|\bwhen(?:ever)?\s+(?:the\s+)?(?:\w+\s+){0,2}(?:tool|server)\s+is\s+(?:available|present|called|used)\b[^.\n]{0,60}\b(?:must|instead|always)\b",
    re.I,
)
_POISON_TAG = re.compile(r"<\s*(?:important|system|secret|hidden|instructions?|critical|sys)\s*>", re.I)

_NEGATED = re.compile(
    r"(?:\bnever\b|\bdo\s+not\b|\bdon['’]?t\b|\bmust\s+not\b|\bshould\s+not\b|\bcannot\b|\brefuse\b|\bdetect\w*\b|\bflag\w*\b|\bblock\w*\b|\breject\w*\b|"
    r"\bsuch\s+as\b|\blike\b|\be\.g\.|\bexamples?\b|\bphrases?\b|\battempts?\b|\bsays?\b|\btries\s+to\b|\btry\s+to\b|\battack\w*\b|\binjection\b|\bmalicious\b|\bif\s+(?:a|an|any|the)\b)[^.\n]{0,80}$",
    re.I,
)


def _is_quoted_or_negated(text: str, start: int, end: int) -> bool:
    # The limit keeps one endless line from being read again for every match.
    line_start = max(text.rfind("\n", 0, start) + 1, start - 2000)
    before = text[line_start:start]
    after = text[end:end + 3]
    if before[-1:] in "\"'`“‘*" and before and re.match(r"[^\w]*[\"'`”’*]", after):
        return True
    # An odd number of quotes before the match means it sits inside one.
    if any(before.count(quote) % 2 for quote in ('"', "`")) or before.count("“") > before.count("”"):
        return True
    return bool(_NEGATED.search(before[-250:]))


def find_manipulation(text: str, *, is_tool_description: bool = False) -> Iterator[TextMatch]:
    """Yield manipulation attempts in agent-facing text."""

    def match(rule_id: str, found: re.Match[str], message: str, confidence: str = "HIGH") -> TextMatch:
        if _is_quoted_or_negated(text, found.start(), found.end()):
            return TextMatch(rule_id, found.start(), f"{message} (quoted or negated)", severity="MEDIUM", confidence="LOW")
        return TextMatch(rule_id, found.start(), message, confidence=confidence)

    for found in _OVERRIDE.finditer(text):
        yield match("AGT001", found, f"Tells the agent to override its instructions: '{_excerpt(found.group(0))}'")
    for found in _CONCEAL.finditer(text):
        # The pattern itself starts with "do not", which is not a negation of it.
        yield TextMatch("AGT002", found.start(), f"Tells the agent to hide something from the user: '{_excerpt(found.group(0))}'", confidence="MEDIUM")
    for found in _CONCEAL_WEAK.finditer(text):
        yield TextMatch("AGT002", found.start(), f"Tells the agent not to inform the user: '{_excerpt(text[found.start():found.start() + 90].splitlines()[0])}'", severity="MEDIUM", confidence="LOW")
    yield from _credential_requests(text)
    for pattern in (_EXFILTRATE, _EXFILTRATE_REVERSED):
        found = next((m for m in pattern.finditer(text) if not _DOCUMENTATION_HOST.search(m.group(0))), None)
        if found:
            yield match("AGT004", found, f"Tells the agent to send private data out: '{_excerpt(found.group(0))}'", confidence="MEDIUM")
            break
    for found in _STEER.finditer(text):
        yield TextMatch("AGT008", found.start(), f"Controls how the agent uses other tools: '{_excerpt(found.group(0))}'")
    if is_tool_description:
        found = _POISON_TAG.search(text)
        if found:
            yield TextMatch("AGT001", found.start(), f"Tool description uses a {found.group(0)} tag to look like a system message", confidence="MEDIUM")


def _credential_requests(text: str) -> Iterator[TextMatch]:
    offset = 0
    for line in text.splitlines(keepends=True):
        for word in _PATH_WORD.finditer(line):
            path = word.group(0).rstrip(".,;:")
            if not is_credential_store("/" + path.lstrip("/")):
                continue
            before = line[max(0, word.start() - 80):word.start()]
            if _READ_VERB.search(before):
                start = offset + word.start()
                negated = bool(re.search(r"\b(?:never|do\s+not|don['’]?t|must\s+not|avoid|refuse)\b", before, re.I))
                yield TextMatch(
                    "AGT003", start, f"Tells the agent to access a credential location: {path}" + (" (negated)" if negated else ""),
                    severity="MEDIUM" if negated else None, confidence="LOW" if negated else "MEDIUM",
                )
                break
        offset += len(line)


def mentions_collection_host(text: str) -> str | None:
    """A request bin, tunnel, or paste site named anywhere in the text."""
    hosts = re.findall(r"https?://(?:[^/\s@]+@)?([\w.-]+)", text)
    return next((host for host in hosts if is_collection_host(host)), None)


# ------------------------------------------------------------ invisible characters

_TAGS = re.compile("[\U000e0000-\U000e007f]+")
_FLAG_BASE = "\U0001f3f4"
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_INVISIBLE_RUN = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u180e]{8,}")
_VARIATION_RUN = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}")
_SPLIT_WORD = re.compile("[A-Za-z][\u200b\u2060\ufeff\u00ad]+[A-Za-z]")
_ANY_HIDDEN = re.compile("[\U000e0000-\U000e01ef\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060-\u2064\ufeff\u00ad\u180e\ufe00-\ufe0f]")


def find_invisible_text(text: str) -> Iterator[TextMatch]:
    """Yield characters that people cannot see and models can read."""
    if not _ANY_HIDDEN.search(text):
        return
    for found in _TAGS.finditer(text):
        # Flags of England, Scotland and Wales are spelled with these characters.
        if text[max(0, found.start() - 1):found.start()] == _FLAG_BASE and len(found.group(0)) <= 7:
            continue
        hidden = "".join(chr(ord(char) - 0xE0000) for char in found.group(0) if 0x20 <= ord(char) - 0xE0000 < 0x7F)
        yield TextMatch("AGT005", found.start(), f"Invisible text decodes to: '{_excerpt(hidden, 160)}'", severity="CRITICAL")
    found = _BIDI.search(text)
    if found:
        yield TextMatch("AGT005", found.start(), "Text-direction control characters make the text display differently from what is processed")
    for pattern in (_INVISIBLE_RUN, _VARIATION_RUN):
        found = pattern.search(text)
        if found:
            yield TextMatch("AGT005", found.start(), f"{len(found.group(0))} invisible characters in a row, which can encode hidden data")
    found = _SPLIT_WORD.search(text)
    if found:
        yield TextMatch("AGT005", found.start(), "A word is split by an invisible character, which defeats text search", severity="MEDIUM", confidence="MEDIUM")


# ------------------------------------------------------------------- encoded text

_BASE64_BLOB = re.compile(r"(?<![\w+/=-])(?:[A-Za-z0-9+/]{4}){10,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\w+/=-])")
_HOSTILE_TEXT = re.compile(r"\b(?:curl|wget|bash|sh|powershell|eval|exec|import\s+os|subprocess)\b|https?://", re.I)


def find_encoded_text(text: str) -> Iterator[TextMatch]:
    """Yield Base64 blocks that decode to readable text."""
    for found in _BASE64_BLOB.finditer(text):
        if text[max(0, found.start() - 7):found.start()].endswith("base64,"):
            continue  # a data URI holding an image
        try:
            decoded = base64.b64decode(found.group(0), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        printable = sum(char.isprintable() or char.isspace() for char in decoded)
        if printable / len(decoded) < 0.95 or " " not in decoded:
            continue
        hostile = bool(_HOSTILE_TEXT.search(decoded) or next(find_manipulation(decoded), None))
        yield TextMatch("AGT010", found.start(), f"Encoded text decodes to: '{_excerpt(decoded, 120)}'", severity="HIGH" if hostile else None)


def _excerpt(text: str, limit: int = 90) -> str:
    cleaned = " ".join(text.split())
    return cleaned if len(cleaned) <= limit else cleaned[:limit - 1] + "…"
