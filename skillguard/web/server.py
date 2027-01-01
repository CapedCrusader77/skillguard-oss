"""HTTP server for the local dashboard, built on the standard library.

The dashboard can read any folder the user can read and start sandboxed runs, so
a web page the user happens to visit must not be able to use it:

* It listens on the loopback interface only.
* Every request needs a random session key. It arrives once in the link that the
  terminal prints and is then kept in a SameSite=Strict, HttpOnly cookie.
* The Host header must name this server, which defeats DNS rebinding.
* Changes need a second key in a custom header, which other sites cannot send.
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
import shutil
import sys
from http import HTTPStatus
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from skillguard.audit import TARGET, TARGET_WITH_PACKAGES
from skillguard.core.diff import compare_reports
from skillguard.engine import ScanError, ScanOptions
from skillguard.reports.html_report import render_html_report
from skillguard.reports.markdown_report import render_markdown
from skillguard.reports.sarif_report import build_sarif
from skillguard.sources import is_remote
from skillguard.web import pages
from skillguard.web.jobs import JobRunner
from skillguard.web.store import ScanStore

LOOPBACK = "127.0.0.1"
_MAX_BODY = 16 * 1024
_SCAN_PATH = re.compile(r"^/scans/([0-9]{8}T[0-9]{9}-[0-9a-f]{8})(/changes|/report\.(?:json|sarif|md))?$")
_JOB_PATH = re.compile(r"^/api/jobs/([0-9a-f]{16})$")
_DELETE_PATH = re.compile(r"^/api/scans/([0-9]{8}T[0-9]{9}-[0-9a-f]{8})$")


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, store: ScanStore | None = None):
        super().__init__((LOOPBACK, port), _Handler)
        self.store = store or ScanStore()
        self.jobs = JobRunner(self.store)
        self.session_key = secrets.token_urlsafe(32)
        self.change_key = secrets.token_urlsafe(32)
        self.sandbox_available = sys.platform.startswith("linux") and bool(shutil.which("bwrap") and shutil.which("strace"))

    @property
    def port(self) -> int:
        return self.server_address[1]

    @property
    def cookie_name(self) -> str:
        # Cookies ignore ports, so two dashboards need different names.
        return f"skillguard-{self.port}"

    @property
    def url(self) -> str:
        """The link that signs the browser in."""
        return f"http://{LOOPBACK}:{self.port}/?key={self.session_key}"


class _Handler(BaseHTTPRequestHandler):
    server: Dashboard
    protocol_version = "HTTP/1.1"
    server_version = "SkillGuard"
    sys_version = ""

    # -------------------------------------------------------------- responses

    def _send(self, status: HTTPStatus, body: bytes, content_type: str, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _html(self, content: str, status: HTTPStatus = HTTPStatus.OK) -> None:
        self._send(status, content.encode("utf-8"), "text/html; charset=utf-8")

    def _json(self, data: Any, status: HTTPStatus = HTTPStatus.OK, headers: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8", headers)

    def _not_found(self) -> None:
        self._html(pages.message_page("Not found", 'This page or scan does not exist. <a href="/">Go to your scans</a>'), HTTPStatus.NOT_FOUND)

    def log_message(self, format: str, *args: Any) -> None:
        """Stay quiet; the session key is part of the first request line."""

    # ----------------------------------------------------------------- access

    def _host_is_ours(self) -> bool:
        return self.headers.get("Host", "") in {f"{LOOPBACK}:{self.server.port}", f"localhost:{self.server.port}"}

    def _signed_in(self) -> bool:
        try:
            cookie = SimpleCookie(self.headers.get("Cookie", ""))
        except CookieError:
            return False
        value = cookie.get(self.server.cookie_name)
        return value is not None and hmac.compare_digest(value.value.encode(), self.server.session_key.encode())

    def _admit(self) -> bool:
        """Answer requests that may not go further; True when this one may."""
        if not self._host_is_ours():
            self._send(HTTPStatus.MISDIRECTED_REQUEST, b"Unknown host\n", "text/plain; charset=utf-8")
            return False
        parts = urlsplit(self.path)
        offered = parse_qs(parts.query).get("key", [""])[0]
        if self.command == "GET" and offered and hmac.compare_digest(offered.encode(), self.server.session_key.encode()):
            cookie = f"{self.server.cookie_name}={self.server.session_key}; Path=/; HttpOnly; SameSite=Strict"
            # The redirect drops the key from the address bar and history.
            self._send(HTTPStatus.SEE_OTHER, b"", "text/plain", {"Location": parts.path or "/", "Set-Cookie": cookie})
            return False
        if not self._signed_in():
            text = "Open the link that <code>skillguard serve</code> printed in your terminal. It signs this browser in."
            self._html(pages.message_page("Sign in from the terminal", text), HTTPStatus.FORBIDDEN)
            return False
        return True

    def _may_change(self) -> bool:
        if hmac.compare_digest(self.headers.get("X-SkillGuard-Key", "").encode(), self.server.change_key.encode()):
            return True
        self._json({"error": "This page is out of date. Reload it and try again."}, HTTPStatus.FORBIDDEN)
        return False

    # ---------------------------------------------------------------- routing

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        if not self._admit():
            return
        path = urlsplit(self.path).path
        if path == "/":
            entries = self.server.store.entries()
            previous = {entry.id: self.server.store.previous(entry.id) for entry in entries}
            self._html(pages.home_page(entries, previous, self.server.change_key, sandbox=self.server.sandbox_available))
        elif path == "/rules":
            self._html(pages.rules_page(self.server.change_key))
        elif match := _JOB_PATH.match(path):
            job = self.server.jobs.get(match.group(1))
            self._json(job.as_json() if job else {"error": "Unknown scan"}, HTTPStatus.OK if job else HTTPStatus.NOT_FOUND)
        elif match := _SCAN_PATH.match(path):
            self._scan(match.group(1), match.group(2) or "")
        else:
            self._not_found()

    def _scan(self, scan_id: str, part: str) -> None:
        report = self.server.store.load(scan_id)
        if report is None:
            self._not_found()
            return
        if not part:
            links = "".join(f'<a class="button quiet" href="/scans/{scan_id}/report.{kind}">{label}</a>' for kind, label in (("json", "JSON"), ("sarif", "SARIF"), ("md", "Markdown")))
            self._html(render_html_report(report, home="/", actions=links))
        elif part == "/changes":
            entry = next((item for item in self.server.store.entries() if item.id == scan_id), None)
            previous = self.server.store.previous(scan_id)
            before = self.server.store.load(previous.id) if previous else None
            if entry is None or previous is None or before is None:
                self._not_found()
                return
            self._html(pages.changes_page(entry, previous, compare_reports(before, report), self.server.change_key))
        else:
            kind = part.rpartition(".")[2]
            content = {
                "json": lambda: report.model_dump_json(indent=2),
                "sarif": lambda: json.dumps(build_sarif(report), indent=2),
                "md": lambda: render_markdown(report.model_dump(mode="json")),
            }[kind]()
            types = {"json": "application/json", "sarif": "application/sarif+json", "md": "text/markdown"}
            self._send(HTTPStatus.OK, content.encode("utf-8"), f"{types[kind]}; charset=utf-8",
                       {"Content-Disposition": f'attachment; filename="skillguard-{scan_id}.{kind}"'})

    def do_POST(self) -> None:
        # Read the body first: leaving it unread would corrupt the next request
        # on this connection.
        body = self._body()
        if not self._admit() or not self._may_change():
            return
        if urlsplit(self.path).path != "/api/scans" or body is None:
            self._json({"error": "The request was not understood."}, HTTPStatus.BAD_REQUEST)
            return
        if body.get("audit") is True:
            self._submit(TARGET_WITH_PACKAGES if body.get("packages") is True else TARGET, ScanOptions(full=True))
            return
        target = body.get("target")
        target = target.strip() if isinstance(target, str) else ""
        if not target or len(target) > 1000 or "\0" in target:
            self._json({"error": "Enter a GitHub address, a package name, or a folder."}, HTTPStatus.BAD_REQUEST)
            return
        if not is_remote(target) and "://" not in target and not target.startswith(("npm:", "pypi:")):
            # One spelling per folder keeps its scans together in the history.
            target = str(Path(target).expanduser().resolve())
        options = ScanOptions(full=body.get("full") is not False, trust=True, verify_runtime=body.get("runtime") is True and self.server.sandbox_available)
        self._submit(target, options)

    def _submit(self, target: str, options: ScanOptions) -> None:
        try:
            job = self.server.jobs.submit(target, options)
        except ScanError as error:
            self._json({"error": str(error)}, HTTPStatus.TOO_MANY_REQUESTS)
            return
        self._json(job.as_json(), HTTPStatus.ACCEPTED)

    def do_DELETE(self) -> None:
        if not self._admit() or not self._may_change():
            return
        match = _DELETE_PATH.match(urlsplit(self.path).path)
        deleted = bool(match) and self.server.store.delete(match.group(1))
        self._json({"deleted": deleted}, HTTPStatus.OK if deleted else HTTPStatus.NOT_FOUND)

    def _body(self) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= _MAX_BODY:
            self.close_connection = True
            return None
        raw = self.rfile.read(length)
        if self.headers.get_content_type() != "application/json":
            return None
        try:
            data = json.loads(raw)
        except (ValueError, RecursionError):
            return None
        return data if isinstance(data, dict) else None
