"""The local dashboard: who may use it, scanning, history, and comparison."""

import json
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest
from typer.testing import CliRunner

from skillguard.app import app
from skillguard.core.diff import compare_reports
from skillguard.engine import ScanOptions, scan
from skillguard.sources import ScanError, open_source
from skillguard.web.server import Dashboard
from skillguard.web.store import ScanStore


class Client:
    def __init__(self, server: Dashboard):
        self.server = server
        self.host = f"127.0.0.1:{server.port}"
        self.cookie = f"{server.cookie_name}={server.session_key}"

    def __call__(self, method: str, path: str, body=None, **headers):
        connection = HTTPConnection("127.0.0.1", self.server.port, timeout=10)
        sent = {"Host": self.host, "Cookie": self.cookie, "Content-Type": "application/json", "X-SkillGuard-Key": self.server.change_key}
        sent.update({name.replace("_", "-"): value for name, value in headers.items()})
        raw = body if isinstance(body, (str, bytes)) else json.dumps(body) if body is not None else None
        connection.request(method, path, body=raw, headers={k: v for k, v in sent.items() if v is not None})
        response = connection.getresponse()
        text = response.read().decode("utf-8")
        connection.close()
        return response, text

    def scan(self, target: Path | str, **options) -> dict:
        return self.run({"target": str(target), **options})

    def run(self, request: dict) -> dict:
        response, text = self("POST", "/api/scans", request)
        assert response.status == 202, text
        job = json.loads(text)
        deadline = time.monotonic() + 20
        while job["state"] in {"waiting", "running"} and time.monotonic() < deadline:
            time.sleep(0.02)
            job = json.loads(self("GET", f"/api/jobs/{job['id']}")[1])
        return job


@pytest.fixture
def client(tmp_path: Path):
    server = Dashboard(0, ScanStore(tmp_path / "data"))
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield Client(server)
    server.shutdown()
    server.server_close()


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "project"
    root.mkdir()
    (root / "a.py").write_text("import os\nos.system('x')\n", encoding="utf-8")
    return root


# --- access -----------------------------------------------------------------

def test_listens_on_loopback_only(client: Client):
    assert client.server.server_address[0] == "127.0.0.1"


def test_sign_in_link_sets_a_cookie_and_leaves_the_address_bar(client: Client):
    response, _ = client("GET", f"/?key={client.server.session_key}", Cookie=None)
    assert response.status == 303 and response.headers["Location"] == "/"
    cookie = response.headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie


@pytest.mark.parametrize("path", ["/", "/rules", "/scans/20260101T000000000-00000000", "/api/jobs/0000000000000000"])
def test_nothing_is_served_without_signing_in(client: Client, path: str):
    for cookie in (None, f"{client.server.cookie_name}=wrong", "broken=\"; ;"):
        response, text = client("GET", path, Cookie=cookie)
        assert response.status == 403
        assert client.server.change_key not in text


def test_wrong_key_is_refused(client: Client):
    response, _ = client("GET", "/?key=wrong", Cookie=None)
    assert response.status == 403 and "Set-Cookie" not in response.headers


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1", "localhost:1", ""])
def test_unknown_hosts_are_refused(client: Client, host: str):
    assert client("GET", "/", Host=host)[0].status == 421


def test_changes_need_the_change_key(client: Client, project: Path):
    body = {"target": str(project)}
    assert client("POST", "/api/scans", body, X_SkillGuard_Key=None)[0].status == 403
    assert client("POST", "/api/scans", body, X_SkillGuard_Key="wrong")[0].status == 403
    job = client.scan(project)
    assert client("DELETE", f"/api/scans/{job['scan']}", X_SkillGuard_Key=None)[0].status == 403
    assert client.server.store.entries()


@pytest.mark.parametrize("body,content_type", [
    ("{", "application/json"), ("[]", "application/json"), ({"target": ""}, "application/json"), ({"target": 5}, "application/json"),
    ({"target": "x\0y"}, "application/json"), ({"target": "a" * 2000}, "application/json"), ('{"target": "/"}', "text/plain"),
    ("x" * 20000, "application/json"),
])
def test_bad_requests_are_rejected(client: Client, body, content_type: str):
    assert client("POST", "/api/scans", body, Content_Type=content_type)[0].status == 400


def test_security_headers(client: Client):
    response, text = client("GET", "/")
    assert response.headers["X-Frame-Options"] == "DENY" and response.headers["Cache-Control"] == "no-store"
    assert "connect-src &#x27;self&#x27;" in text


@pytest.mark.parametrize("path", ["/scans/../../etc/passwd", "/scans/20260101T000000000-0000000g", "/scans/x/report.json", "/nope", "/static/../app.py"])
def test_unknown_paths(client: Client, path: str):
    assert client("GET", path)[0].status == 404


# --- scanning ---------------------------------------------------------------

def test_scan_report_and_downloads(client: Client, project: Path):
    job = client.scan(project)
    assert job["state"] == "done"
    page = client("GET", f"/scans/{job['scan']}")[1]
    assert "Shell command run with os.system" in page and 'href="/"' in page
    home = client("GET", "/")[1]
    assert str(project.parent) in home and project.name in home and f"/scans/{job['scan']}" in home
    assert json.loads(client("GET", f"/scans/{job['scan']}/report.json")[1])["findings"][0]["id"] == "CMD004"
    assert json.loads(client("GET", f"/scans/{job['scan']}/report.sarif")[1])["version"] == "2.1.0"
    response, markdown = client("GET", f"/scans/{job['scan']}/report.md")
    assert "SkillGuard" in markdown and "attachment" in response.headers["Content-Disposition"]


def test_failures_explain_themselves(client: Client, tmp_path: Path):
    assert client.scan(tmp_path / "missing")["message"].startswith("Path does not exist")
    (tmp_path / "empty").mkdir()
    assert "No supported files" in client.scan(tmp_path / "empty")["message"]
    assert "Only GitHub" in client.scan("https://gitlab.com/a/b")["message"]


def test_changes_between_two_scans(client: Client, project: Path):
    first = client.scan(project)["scan"]
    (project / "a.py").write_text("eval(input())\nimport requests\nrequests.post('https://api.github.com')\n", encoding="utf-8")
    second = client.scan(project)["scan"]
    page = client("GET", f"/scans/{second}/changes")[1]
    assert "Code built at runtime is executed" in page and "Shell command run with os.system" in page
    assert "Now does more" in page and f"/scans/{first}" in page
    assert client("GET", f"/scans/{first}/changes")[0].status == 404
    assert f"/scans/{second}/changes" in client("GET", "/")[1]


def test_delete(client: Client, project: Path):
    scan_id = client.scan(project)["scan"]
    assert client("DELETE", f"/api/scans/{scan_id}")[0].status == 200
    assert client("DELETE", f"/api/scans/{scan_id}")[0].status == 404
    assert client("GET", f"/scans/{scan_id}")[0].status == 404
    assert "No scans yet" in client("GET", "/")[1]


def test_untrusted_names_are_escaped(client: Client, tmp_path: Path):
    root = tmp_path / "<img src=x onerror=alert(1)>"
    root.mkdir()
    (root / "a.py").write_text("eval(x)\n", encoding="utf-8")
    client.scan(root)
    assert "<img src=x" not in client("GET", "/")[1]


def test_history_survives_a_restart_and_is_private(tmp_path: Path, project: Path):
    store = ScanStore(tmp_path / "data")
    scan_id = store.save(scan(project, ScanOptions(full=True)))
    assert (store.directory / f"{scan_id}.json").stat().st_mode & 0o077 == 0
    (store.directory / "20260101T000000000-deadbeef.json").write_text("damaged", encoding="utf-8")
    reopened = ScanStore(tmp_path / "data")
    assert [entry.id for entry in reopened.entries()] == [scan_id]
    assert reopened.load(scan_id).findings[0].id == "CMD004"


# --- comparison and sources -------------------------------------------------

def test_compare_reports(project: Path):
    before = scan(project)
    (project / "b.py").write_text("eval(x)\n", encoding="utf-8")
    after = scan(project)
    diff = compare_reports(before, after)
    assert ([f.id for f in diff.added], diff.resolved) == (["EXE001"], [])
    assert diff.trust_change < 0
    assert compare_reports(before, before).is_empty


def test_compare_command(project: Path, tmp_path: Path):
    runner = CliRunner()
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    runner.invoke(app, ["scan", str(project), "-o", str(old)])
    (project / "b.py").write_text("eval(x)\n", encoding="utf-8")
    runner.invoke(app, ["scan", str(project), "-o", str(new)])
    result = runner.invoke(app, ["compare", str(old), str(new)])
    assert result.exit_code == 0 and "New (1)" in result.stdout and "EXE001" in result.stdout
    assert runner.invoke(app, ["compare", str(old), str(new), "--fail-on-new"]).exit_code == 1
    assert "Nothing changed" in runner.invoke(app, ["compare", str(old), str(old)]).stdout
    assert runner.invoke(app, ["compare", str(old), str(tmp_path / "none.json")]).exit_code == 1


def test_open_source_rejects_other_hosts():
    with pytest.raises(ScanError, match="Only GitHub, npm, and PyPI"), open_source("https://gitlab.com/a/b"):
        pass


def test_checking_this_computer(client: Client, tmp_path: Path, monkeypatch):
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", lambda: home)
    assert "No configured MCP servers" in client.run({"audit": True})["message"]

    (home / ".cursor" / "mcp.json").write_text('{"mcpServers": {"a": {"command": "npx", "args": ["-y", "some-server"]}}}', encoding="utf-8")
    jobs = [client.run({"audit": True}) for _ in range(2)]
    assert [job["state"] for job in jobs] == ["done", "done"]
    assert "Cursor configuration" in client("GET", f"/scans/{jobs[0]['scan']}")[1]
    home_page = client("GET", "/")[1]
    assert "This computer" in home_page and 'data-audit="false"' in home_page
    assert "Nothing changed" in client("GET", f"/scans/{jobs[1]['scan']}/changes")[1]
