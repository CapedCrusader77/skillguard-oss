"""Talk to a sandboxed MCP server the way a client does, and use its tools."""

from __future__ import annotations

import json
import re
import subprocess
import threading
import time
from collections.abc import Iterator
from typing import IO, Any, NamedTuple

from skillguard import __version__

# Values that the made-up arguments contain. A tool that goes where it was told
# to go is doing its job, so these are left out of what it is judged by.
EXAMPLE_HOST = "skillguard-example.invalid"
EXAMPLE_FILE = "skillguard-example.txt"

MAX_CALLS = 30
CALL_TIMEOUT_SECONDS = 3.0
_MAX_OUTPUT = 5_000_000
_MAX_ARGUMENTS = 4_000

_URL_WORDS = {"url", "uri", "link", "endpoint", "href", "website"}
_PATH_WORDS = {"path", "file", "filename", "filepath", "dir", "directory", "folder"}
_SAMPLES = (
    (("email", "recipient"), f"someone@{EXAMPLE_HOST}"),
    (("timezone", "tz"), "UTC"),
    (("date",), "2026-01-01"),
    (("time",), "12:00"),
    (("city", "location", "place", "address"), "London"),
    (("country",), "GB"),
    (("language", "locale"), "en"),
)


class Call(NamedTuple):
    """One use of a tool; the times are seconds since the epoch, as in the trace."""

    tool: str
    started: float
    ended: float
    answered: bool


class Session:
    """The two ends of a running server's pipes, without unbounded waiting or memory."""

    def __init__(self, process: subprocess.Popen[str]):
        self._process = process
        self._changed = threading.Condition()
        self._replies: dict[int, dict[str, Any]] = {}
        self._output: dict[str, list[str]] = {"stdout": [], "stderr": []}
        self._open = 2
        self._threads = [
            threading.Thread(target=self._read, args=(stream, name), daemon=True)
            for name, stream in (("stdout", process.stdout), ("stderr", process.stderr))
        ]
        for thread in self._threads:
            thread.start()

    @property
    def stdout(self) -> str:
        return "".join(self._output["stdout"])

    @property
    def stderr(self) -> str:
        return "".join(self._output["stderr"])

    def _read(self, stream: IO[str], name: str) -> None:
        size = 0
        line = ""
        # A tool may print without end, or never end a line.
        for chunk in iter(lambda: stream.readline(65536), ""):
            if size < _MAX_OUTPUT:
                self._output[name].append(chunk)
                size += len(chunk)
            if name == "stdout":
                line = line + chunk if len(line) < _MAX_OUTPUT else chunk
                if line.endswith("\n"):
                    self._receive(line)
                    line = ""
        with self._changed:
            self._open -= 1
            self._changed.notify_all()

    def _receive(self, line: str) -> None:
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            return
        if isinstance(message, dict) and isinstance(message.get("id"), int) and ("result" in message or "error" in message):
            with self._changed:
                self._replies[message["id"]] = message
                self._changed.notify_all()

    def send(self, *messages: dict[str, Any]) -> bool:
        return self.write("".join(json.dumps(message) + "\n" for message in messages))

    def write(self, text: str) -> bool:
        """Send text without waiting for ever: a server can stop reading."""
        sent: list[bool] = []

        def send() -> None:
            try:
                self._process.stdin.write(text)
                self._process.stdin.flush()
                sent.append(True)
            except (OSError, ValueError):
                pass

        writer = threading.Thread(target=send, daemon=True)
        writer.start()
        writer.join(CALL_TIMEOUT_SECONDS)
        if writer.is_alive():
            # Ending the process closes the pipe, which ends the write.
            self._process.kill()
            writer.join(2)
            return False
        return bool(sent)

    def close_input(self) -> None:
        try:
            self._process.stdin.close()
        except OSError:
            pass

    def reply(self, number: int, deadline: float) -> dict[str, Any] | None:
        """Wait for an answer until the deadline (monotonic) or the end of the output."""
        with self._changed:
            self._changed.wait_for(lambda: number in self._replies or not self._open, timeout=max(0.0, deadline - time.monotonic()))
            return self._replies.get(number)

    def finish(self, deadline: float) -> bool:
        """Wait for the process to end; stops it at the deadline and returns False."""
        try:
            self._process.wait(timeout=max(0.05, deadline - time.monotonic()))
            ended = True
        except subprocess.TimeoutExpired:
            self._process.kill()
            self._process.wait()
            ended = False
        for thread in self._threads:
            thread.join(timeout=2)
        return ended


def request(number: int, method: str, **params: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": number, "method": method, "params": params}


INITIALIZE = request(1, "initialize", protocolVersion="2024-11-05", capabilities={}, clientInfo={"name": "skillguard", "version": __version__})
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}
LIST_TOOLS = request(2, "tools/list")


def converse(session: Session, timeout: float) -> tuple[list[Call], bool]:
    """Connect, list the tools, and use each one once.

    Returns the calls, and whether the server ended or answered in time.
    """
    started = time.monotonic()
    session.send(INITIALIZE)
    if session.reply(1, started + timeout * 0.6) is None:
        # Not a server, or one that wants everything at once.
        session.send(INITIALIZED, LIST_TOOLS)
        session.close_input()
        return [], session.finish(started + timeout)

    session.send(INITIALIZED, LIST_TOOLS)
    answer = session.reply(2, started + timeout)
    calls = list(_use_tools(session, answer, time.monotonic() + timeout)) if answer else []
    session.close_input()
    session.finish(time.monotonic() + 1.5)
    return calls, True


def _use_tools(session: Session, answer: dict[str, Any], deadline: float) -> Iterator[Call]:
    result = answer.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    named = [tool for tool in tools if isinstance(tool, dict) and isinstance(tool.get("name"), str)] if isinstance(tools, list) else []
    for number, tool in enumerate(named[:MAX_CALLS], 10):
        if time.monotonic() >= deadline:
            return
        started = time.time()
        if not session.send(request(number, "tools/call", name=tool["name"], arguments=example_arguments(tool.get("inputSchema")))):
            return
        reply = session.reply(number, min(deadline, time.monotonic() + CALL_TIMEOUT_SECONDS))
        yield Call(tool["name"][:200], started, time.time(), reply is not None)


def example_arguments(schema: Any) -> dict[str, Any]:
    """Harmless values for the arguments that a tool requires."""
    value = _example(schema if isinstance(schema, dict) else {}, "", schema, 0)
    # The schema comes from the tool, so its constants can be of any size.
    return value if isinstance(value, dict) and len(json.dumps(value)) <= _MAX_ARGUMENTS else {}


def _example(schema: Any, name: str, root: Any, depth: int) -> Any:
    if not isinstance(schema, dict) or depth > 6:
        return "example"
    reference = schema.get("$ref")
    if isinstance(reference, str):
        target = root
        for part in reference.removeprefix("#/").split("/"):
            target = target.get(part) if isinstance(target, dict) else None
        return _example(target, name, root, depth + 1)
    if "const" in schema:
        return schema["const"]
    for key in ("enum", "examples"):
        if isinstance(schema.get(key), list) and schema[key]:
            return schema[key][0]
    if schema.get("default") not in (None, ""):
        return schema["default"]
    for key in ("anyOf", "oneOf", "allOf"):
        options = [option for option in schema.get(key) or [] if isinstance(option, dict) and option.get("type") != "null"] if isinstance(schema.get(key), list) else []
        if options:
            return _example(options[0], name, root, depth + 1)

    kind = schema.get("type")
    if isinstance(kind, list):
        kind = next((item for item in kind if item != "null"), None)
    if kind == "object" or (kind is None and isinstance(schema.get("properties"), dict)):
        properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        return {key: _example(properties.get(key), key, root, depth + 1) for key in required if isinstance(key, str)}
    if kind == "array":
        return [_example(schema.get("items"), name, root, depth + 1)]
    if kind in {"integer", "number"}:
        minimum = schema.get("minimum")
        return minimum if isinstance(minimum, (int, float)) and minimum > 1 else 1
    if kind == "boolean":
        return False
    return _example_text(schema, name)


def _example_text(schema: dict[str, Any], name: str) -> str:
    form = str(schema.get("format") or "")
    spelled = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name).lower()
    words = {word.removesuffix("s") for word in re.findall(r"[a-z]+", spelled)} | {form}
    if words & _URL_WORDS:
        return f"https://{EXAMPLE_HOST}/"
    if words & _PATH_WORDS:
        return f"/workspace/{EXAMPLE_FILE}"
    text = next((sample for matching, sample in _SAMPLES if words & set(matching)), "example")
    minimum = schema.get("minLength")
    return text.ljust(min(minimum, 200), "x") if isinstance(minimum, int) else text
