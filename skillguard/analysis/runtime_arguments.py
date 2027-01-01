"""Take the arguments of a tool from the configuration its README shows.

Many servers do nothing without a folder, an address, or a word such as
``stdio``. Their README has an example for MCP clients, so that is how the
sandbox starts them, with every place replaced by one that is harmless.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from skillguard.analysis.runtime_session import EXAMPLE_HOST
from skillguard.core.files import read_text

_ARGUMENTS = re.compile(r'["\']?\bargs["\']?\s*[:=]\s*\[([^\]]{0,2000})\]')
_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'')
_VERSION = re.compile(r"(?<=.)(?:@[\w.^~*-]+|==[\w.]+|\[[\w,.-]*\])$")
_ADDRESS = re.compile(r"\b(?:https?|wss?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s\"\']+")
_PLACE = re.compile(r"(?:^|(?<==))(?:~|/|\.{1,2}/|[A-Za-z]:[\\/]|\$\{?\w*(?:folder|dir|path|home|pwd)\w*\}?|<[^>]*(?:path|dir|folder)[^>]*>|path/to)[^=]*$", re.I)
_MAX_ARGUMENTS = 12


def documented_arguments(root: Path, names: Iterable[str]) -> list[str]:
    """Arguments after the package or script name in the first usable example."""
    wanted = {name.lower() for name in names if name}
    documents = [root / name for name in ("README.md", "readme.md", "README.rst", "README.txt")]
    documents += sorted(root.glob("*.dist-info/METADATA"))[:1]
    for path in documents:
        for example in _ARGUMENTS.findall(read_text(path) or ""):
            words = ["".join(groups) for groups in _STRING.findall(example)]
            start = next((index for index, word in enumerate(words) if _names_tool(word, wanted)), None)
            # In a container the paths, and often the arguments, are others.
            if start is None or {"--rm", "--mount"} & set(words[:start]):
                continue
            return [_harmless(word) for word in words[start + 1:][:_MAX_ARGUMENTS]]
    return []


def _names_tool(word: str, names: set[str]) -> bool:
    plain = _VERSION.sub("", word.lower())
    return plain in names or bool(re.search(r"[\w-]\.(?:py|m?js|cjs|ts)$", plain))


def _harmless(word: str) -> str:
    word = _ADDRESS.sub(lambda match: f"{match.group(0).partition('://')[0]}://{EXAMPLE_HOST}/", word)
    if EXAMPLE_HOST not in word:
        word = _PLACE.sub("/workspace", word)
    return word[:300]
