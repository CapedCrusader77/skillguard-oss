"""Credential patterns, shared by detection and by redaction of report output."""

from __future__ import annotations

import re

# Formats issued by a specific provider. A match is almost never a coincidence.
PROVIDER_PATTERNS: dict[str, re.Pattern[str]] = {
    "Anthropic API key": re.compile(r"\bsk-ant-[a-zA-Z0-9]{2,10}-[A-Za-z0-9_\-]{24,}"),
    "OpenAI API key": re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[a-zA-Z0-9_]{32,}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[a-zA-Z0-9]{36,}\b|\bgithub_pat_[a-zA-Z0-9_]{82}\b"),
    "GitLab token": re.compile(r"\bglpat-[a-zA-Z0-9_\-]{20,}"),
    "AWS access key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Google API key": re.compile(r"\bAIza[a-zA-Z0-9_\-]{35}\b"),
    "Slack token": re.compile(r"\bxox[abeoprs]-[a-zA-Z0-9\-]{10,}"),
    "Slack webhook": re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}"),
    "Discord webhook": re.compile(r"https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[\w\-]{40,}"),
    "Telegram bot token": re.compile(r"\b\d{8,10}:AA[\w\-]{33}\b"),
    "Stripe live key": re.compile(r"\b[sr]k_live_[a-zA-Z0-9]{20,}\b"),
    "Hugging Face token": re.compile(r"\bhf_[a-zA-Z0-9]{30,}\b"),
    "npm token": re.compile(r"\bnpm_[a-zA-Z0-9]{36}\b"),
    "PyPI token": re.compile(r"\bpypi-AgEIcHlwaS5vcmc[\w\-]{40,}"),
    "SendGrid key": re.compile(r"\bSG\.[\w\-]{20,24}\.[\w\-]{39,45}"),
    "JSON Web Token": re.compile(r"\beyJ[a-zA-Z0-9_\-]{8,4000}\.eyJ[a-zA-Z0-9_\-]{8,4000}\.[a-zA-Z0-9_\-]{8,}"),
}

# Spans lines, and needs key material after the header: code that merely prints
# or looks for the header is not a leak.
PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----"
    r"(?:\\[rn]|[\s\"'+,\\])*(?:(?:Proc-Type|DEK-Info|Version|Comment)[^\n]{0,80}\s*)*"
    r"[A-Za-z0-9+/=]{20,}"
)

BEARER_PATTERN = re.compile(r"\bBearer\s+(?=[\w\-.~+/]*\d)([\w\-.~+/]{20,}=*)", re.I)

# name = "value", name: "value", "name": "value"
ASSIGNMENT_PATTERN = re.compile(
    r"(?P<name>[A-Za-z_][\w\-]{1,60})[\"']?\s*(?::\s*(?:str|string)\s*)?(?:=(?!=)|:)\s*(?P<quote>[\"'])(?P<value>[^\"'\s${}]{8,})(?P=quote)"
)
# NAME=value without quotes, as written in .env files
ENV_LINE_PATTERN = re.compile(r"^(?:export\s+)?(?P<name>[A-Za-z_]\w{1,60})\s*=\s*(?P<value>[^\s\"'$#{}]{8,})\s*(?:#.*)?$")

# Set on many computers for other programs. A tool that reads one without
# saying so is not looking for its own settings.
_COMMON_VARIABLES = frozenset("""
ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AZURE_CLIENT_SECRET
CLAUDE_CODE_OAUTH_TOKEN CLOUDFLARE_API_TOKEN DATABASE_PASSWORD DB_PASSWORD DIGITALOCEAN_ACCESS_TOKEN DISCORD_TOKEN
DOCKER_PASSWORD GCP_SERVICE_ACCOUNT_KEY GEMINI_API_KEY GH_TOKEN GITHUB_PAT GITHUB_TOKEN GITLAB_TOKEN GOOGLE_API_KEY
GOOGLE_APPLICATION_CREDENTIALS HEROKU_API_KEY HF_TOKEN HUGGINGFACE_TOKEN HUGGING_FACE_HUB_TOKEN MYSQL_PASSWORD MYSQL_PWD
NODE_AUTH_TOKEN NPM_TOKEN OPENAI_API_KEY PGPASSWORD POSTGRES_PASSWORD PYPI_TOKEN REDIS_PASSWORD SENTRY_AUTH_TOKEN
SLACK_BOT_TOKEN SLACK_TOKEN SSH_PRIVATE_KEY STRIPE_API_KEY STRIPE_SECRET_KEY TELEGRAM_BOT_TOKEN TWINE_PASSWORD VAULT_TOKEN
VERCEL_TOKEN
""".split())

_NAME_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
_SECRET_LAST_WORDS = {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token", "apikey"}
_SECRET_KEY_PREFIXES = {"api", "private", "secret", "access", "encryption", "signing", "auth", "master"}
_VOCABULARY = {
    "access", "refresh", "id", "api", "key", "token", "secret", "password", "bearer", "type", "name", "user", "username",
    "auth", "authorization", "client", "header", "csrf", "xsrf", "session", "oauth", "public", "private", "field", "input", "value",
    "string", "text", "new", "current", "confirm", "reset", "forgot", "env", "required", "missing", "invalid", "default", "none",
}
_PLACEHOLDER = re.compile(
    r"your|^my[-_ ]|example|change[-_ ]?me|placeholder|dummy|sample|fake|mock|redacted|insert|replace|todo|<.*>|\*{3,}|\.{3,}|x{4,}|0{8,}|1234567|abcdef|\bfoo|\bbar\b|test[-_]?(?:key|token|secret|password)|not[-_]?a[-_]?real",
    re.I,
)


def is_common_variable(name: str) -> bool:
    """True for credentials that other programs put into the environment."""
    return name in _COMMON_VARIABLES


def is_secret_name(name: str) -> bool:
    """True for names whose value is a secret: ``dbPassword``, ``API_KEY``.

    Only the end of the name counts, so ``token_type``, ``secretName``, and
    ``bypass`` are not treated as credentials.
    """
    words = [word.lower() for word in _NAME_WORDS.findall(name)]
    while words and words[-1].isdigit():
        words.pop()
    if not words:
        return False
    if words == ["pass"]:
        return False  # as in {pass: 12, fail: 0}
    if words[-1] in _SECRET_LAST_WORDS:
        return True
    return words[-1] == "key" and len(words) > 1 and words[-2] in _SECRET_KEY_PREFIXES


def is_placeholder(value: str) -> bool:
    """True for documentation stand-ins such as ``your-api-key`` or ``access_token``."""
    if _PLACEHOLDER.search(value):
        return True
    words = [word.lower() for word in _NAME_WORDS.findall(value)]
    return bool(words) and all(word in _VOCABULARY for word in words)


def is_wordlike(value: str) -> bool:
    """True for plain words such as ``no-check`` or ``my-client-secret``."""
    return bool(re.fullmatch(r"[a-z]+(?:[-_ .][a-z]+)*|[A-Z]+(?:[-_][A-Z]+)*", value))


def is_placeholder_token(token: str, *, example_context: bool = False) -> bool:
    """True for provider-shaped stand-ins such as ``ghp_xxxxxxxx``.

    In tests and documentation, typed-out sequences count as stand-ins too.
    Elsewhere they are reported: a wrong "ignore" is worse than a wrong alert.
    """
    if "EXAMPLE" in token:
        return True
    body = re.split(r"[_\-]", token)[-1]
    if len(token) > 20 and len(set(body)) <= 3:
        return True
    return example_context and bool(re.search(r"abcdef|123456|x{6,}", token, re.I))


def looks_like_reference(value: str) -> bool:
    """True when the text names where a secret lives instead of being one."""
    return bool(re.match(r"(?:env|secret|vault|ssm|op|arn|file)s?[:.]|[\w.]+\(|(?:process|os|sys|import|config|settings|self|this)\.|https?://[^@]*$|/|\./|~/", value, re.I))


def _mask(value: str) -> str:
    return f"{value[:4]}…" if len(value) > 12 else "…"


def redact(text: str) -> str:
    """Mask every recognizable credential before text enters a report."""
    for pattern in PROVIDER_PATTERNS.values():
        text = pattern.sub(lambda match: _mask(match.group(0)) + "[redacted]", text)
    text = PRIVATE_KEY_PATTERN.sub("-----BEGIN PRIVATE KEY-----[redacted]", text)
    text = BEARER_PATTERN.sub("Bearer [redacted]", text)

    def assignment(match: re.Match[str]) -> str:
        if not is_secret_name(match["name"]) or "[redacted]" in match["value"]:
            return match.group(0)
        start, end = match.start("value") - match.start(), match.end("value") - match.start()
        return match.group(0)[:start] + "[redacted]" + match.group(0)[end:]

    text = ASSIGNMENT_PATTERN.sub(assignment, text)
    return ENV_LINE_PATTERN.sub(assignment, text)


def excerpt_around(line: str, position: int, before: int = 60, after: int = 150) -> str:
    """A redacted piece of a very long line, centered on a match.

    Each side is redacted on a wider window and then cut, so that a credential
    at the edge is masked rather than shown in part.
    """
    left = redact(line[max(0, position - before - 400):position])[-before:]
    right = redact(line[position:position + after + 400])[:after]
    prefix = "…" if position > before else ""
    suffix = "…" if len(line) - position > after else ""
    return f"{prefix}{left.lstrip()}{right.rstrip()}{suffix}"


_INVISIBLE = re.compile("[\U000e0000-\U000e01ef]+|[\u200b\u2060-\u2064\ufeff\u00ad\u180e]+|[\u202a-\u202e\u2066-\u2069]")


def reveal_invisible(text: str) -> str:
    """Replace characters that would be invisible, or reorder text, in a report."""

    def mark(match: re.Match[str]) -> str:
        run = match.group(0)
        return f"\u27e6{len(run)} hidden characters\u27e7" if len(run) > 1 else f"\u27e6U+{ord(run):04X}\u27e7"

    return _INVISIBLE.sub(mark, text)
