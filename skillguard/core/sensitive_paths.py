"""Shared knowledge about credential stores and other high-value paths.

Two tiers are kept apart on purpose:

* **Credential stores** (``~/.ssh``, ``~/.aws`` ...) are never an incidental
  read. Touching one is reported unless the tool explicitly documents that path.
* **Heuristic markers** (``secret``, ``token`` ...) only raise severity, because
  names such as ``tokenizer.json`` are common and harmless.
"""

from __future__ import annotations

import re

CREDENTIAL_STORE_MARKERS: tuple[str, ...] = (
    "/.ssh/",
    "/.aws/",
    "/.gnupg/",
    "/.kube/",
    "/.azure/",
    "/.config/gcloud",
    "/.config/gh/",
    "/.docker/config.json",
    "/.netrc",
    "/.git-credentials",
    "/.npmrc",
    "/.pypirc",
    "/.password-store",
    "/.mozilla/firefox",
    "/.config/google-chrome",
    "/library/keychains",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "/etc/shadow",
    "/docker.sock",
)

_HEURISTIC_MARKERS: tuple[str, ...] = (
    "/.ssh", "/.aws", "/.config", "/.env", "passwd", "shadow", "secret", "token",
)

# Another process's environment (or our own through /proc) is a classic way to
# harvest credentials without tripping an "opens ~/.aws" check.
_PROC_ENVIRON_RE = re.compile(r"^/proc/(?:self|thread-self|\d+)/(?:environ|mem)$")


def normalize(path: str) -> str:
    return path.lower().replace("\\", "/")


def is_credential_store(path: str) -> bool:
    """True for locations that hold credentials by definition."""
    lower = normalize(path)
    return bool(_PROC_ENVIRON_RE.match(lower)) or any(marker in lower for marker in CREDENTIAL_STORE_MARKERS)


def is_sensitive_path(path: str) -> bool:
    """True for credential stores and for paths whose name suggests a secret."""
    lower = normalize(path)
    return is_credential_store(lower) or any(marker in lower for marker in _HEURISTIC_MARKERS)
