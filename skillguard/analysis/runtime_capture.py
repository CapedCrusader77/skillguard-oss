"""Bounded, opt-in runtime capture for Python and Node.js tools.

The implementation deliberately refuses to fall back to an unsandboxed run.
On Linux it uses bubblewrap for namespace isolation and strace for syscall
capture. On other platforms it returns a structured ``sandbox_unavailable``
profile that callers can report rather than treating as a pass.

Isolation properties worth knowing when changing this file:

* The target never inherits the host environment. CI jobs keep secrets in
  environment variables, and dependency installation runs with network access.
* ``$HOME`` inside the sandbox is a disposable directory seeded with decoy
  credentials. Tools that check ``os.path.exists`` before reading would
  otherwise leave no evidence, and a decoy value that shows up in the tool's
  output proves the credential was actually used.
"""

from __future__ import annotations

import json
import os
import posixpath
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from pydantic import BaseModel, Field

from skillguard.analysis.runtime_launch import PIP_MOUNT, REQUIREMENTS_FILE, LaunchError, LaunchPlan, pip_folder, plan_launch, registry_dependencies_only
from skillguard.analysis.runtime_requirements import PythonProject
from skillguard.analysis.runtime_session import EXAMPLE_FILE, EXAMPLE_HOST, Call, Session, converse
from skillguard.core.credentials import redact
from skillguard.core.sensitive_paths import is_credential_store, is_sensitive_path
from skillguard.core.startup_paths import location

# HOME inside the sandbox. Kept under /tmp because every tool expects to be able
# to write there.
SANDBOX_HOME = "/tmp"

INSTALL_TIMEOUT_SECONDS = 120

# Forwarded to the dependency-install phase only, so package indexes stay
# reachable behind a corporate proxy. Nothing here is a credential by design.
_NETWORK_ENV_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS",
)

# "WEATHER_API_KEY environment variable is required"
_REQUIRED_VARIABLE = re.compile(
    r"\b(?:required?|missing|must|not\s+(?:set|found|provided|defined|configured)|undefined|provide|please\s+set|set\s+the|need(?:s|ed)?|unset|invalid|empty|no)\b", re.I
)
_VARIABLE_NAME = re.compile(r"(?<![\w$./])[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?![\w/])")
_ERROR_NAME = re.compile(r"(?:ERR|EAI|UND|SSL)_|MODULE_NOT_FOUND")
_MAX_DECOY_VARIABLES = 8

# Read to find out the time zone.
_CLOCK_FILES = {"/etc/timezone", "/etc/conf.d/clock", "/etc/sysconfig/clock", "/var/db/zoneinfo"}

# The name server inside the sandbox, where nobody listens.
_RESOLVER = "127.0.0.1"
_DNS_QUERY = re.compile(r'\bsend(?:to|msg|mmsg)\([^\n]*')
_C_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_C_ESCAPE = re.compile(r"\\(?:([0-7]{1,3})|x([0-9a-fA-F]{2})|(.))")
_C_LETTERS = {"n": "\n", "t": "\t", "r": "\r", "v": "\v", "f": "\f", "a": "\a", "b": "\b"}

_IGNORED_UNIX_SOCKETS = ("/var/run/nscd/", "/run/nscd/", "/run/systemd/", "/var/run/systemd/", "/dev/log")


class RuntimeFileAccess(BaseModel):
    path: str
    modes: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list, description="Tools in use at the time; empty for the start of the server")


class RuntimeNetworkAccess(BaseModel):
    operation: str
    address: str
    port: int | None = None
    family: str | None = None
    tools: list[str] = Field(default_factory=list, description="Tools in use at the time")


class RuntimeProcess(BaseModel):
    executable: str
    arguments: list[str] = Field(default_factory=list)
    tools: list[str] = Field(default_factory=list, description="Tools in use at the time")


class RuntimeTool(BaseModel):
    """A tool the running server announced through ``tools/list``."""

    name: str
    description: str = ""
    called: bool = Field(False, description="Whether it was used once with made-up arguments")
    answered: bool = False


class RuntimeProfile(BaseModel):
    schema_version: str = "1.0"
    target: str
    status: str = "not_run"
    sandbox: str = "bubblewrap+strace"
    entrypoint: str | None = None
    arguments: list[str] = Field(default_factory=list, description="Arguments taken from the example in the README")
    files_touched: list[RuntimeFileAccess] = Field(default_factory=list)
    network_connections: list[RuntimeNetworkAccess] = Field(default_factory=list)
    subprocesses: list[RuntimeProcess] = Field(default_factory=list)
    system_resources: list[str] = Field(default_factory=list)
    tools: list[RuntimeTool] = Field(default_factory=list, description="Tools announced by the running server")
    placeholder_variables: list[str] = Field(default_factory=list, description="Environment variables the tool demanded and got a decoy value for")
    decoys_leaked: list[str] = Field(default_factory=list, description="Decoy credentials whose value appeared in tool output")
    exit_code: int | None = None
    timed_out: bool = False
    duration_seconds: float = 0.0
    stdout: str = ""
    stderr: str = ""
    error: str | None = None
    setup_error: str | None = Field(None, description="Why dependency installation failed, if it did")


class RuntimeCapture:
    def __init__(self, timeout_seconds: float = 10.0, max_output_chars: int = 4000):
        self.timeout_seconds = timeout_seconds
        self.max_output_chars = max_output_chars

    def capture(
        self,
        repo_path: Path,
        *,
        command: Sequence[str] | None = None,
        input_payload: dict | None = None,
    ) -> RuntimeProfile:
        target = Path(repo_path).resolve()
        root = target.parent if target.is_file() else target
        if not target.exists():
            return RuntimeProfile(target=str(target), status="invalid_target", error="Target does not exist")
        if os.name != "posix" or not sys.platform.startswith("linux"):
            return RuntimeProfile(target=str(target), status="sandbox_unavailable", error="Runtime verification requires Linux")

        bwrap = shutil.which("bwrap")
        strace = shutil.which("strace")
        if not bwrap or not strace:
            missing = ", ".join(name for name, value in (("bwrap", bwrap), ("strace", strace)) if not value)
            return RuntimeProfile(target=str(target), status="sandbox_unavailable", error=f"Missing required tool(s): {missing}")

        try:
            plan = LaunchPlan("custom", list(command), command[0]) if command else plan_launch(target, root)
        except LaunchError as exc:
            return RuntimeProfile(target=str(target), status="could_not_execute", error=str(exc))

        with tempfile.TemporaryDirectory(prefix="sg_workspace_") as workspace_dir:
            sandbox_root = Path(workspace_dir) / "repo"
            sandbox_home = Path(workspace_dir) / "home"
            try:
                shutil.copytree(
                    root,
                    sandbox_root,
                    symlinks=True,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "node_modules"),
                )
                decoys = self._plant_decoys(sandbox_home)
            except OSError as exc:
                return RuntimeProfile(target=str(target), status="could_not_execute", error=f"Could not stage sandbox workspace: {exc}")

            # The copy keeps symlinks, and this process is not in the sandbox. A
            # link at a place we write to would lead to a file of the user.
            for name in (".deps", REQUIREMENTS_FILE, EXAMPLE_FILE, ".npmrc", "package-lock.json", "npm-shrinkwrap.json"):
                self._remove(sandbox_root / name)
            self._write_new(sandbox_root / EXAMPLE_FILE, "An example file.\n")

            # Ensure workspace directory permissions for dropped privileges (uid 65534)
            for dirpath, _, filenames in os.walk(workspace_dir):
                self._open_up(dirpath, 0o777)
                for filename in filenames:
                    self._open_up(os.path.join(dirpath, filename), 0o666)

            # Pre-execution: sandboxed dependency installation
            setup_error = self._install_dependencies(bwrap, sandbox_root, plan)
            payload = json.dumps(input_payload) + "\n" if input_payload is not None else None

            def start(arguments: list[str]) -> RuntimeProfile:
                started = replace(plan, command=[*plan.command, *arguments])
                profile = self._run_once(target, started, sandbox_root, sandbox_home, payload, decoys, {})
                demanded = self._demanded_variables(profile) if profile.status in {"crashed", "awaiting_handshake"} else []
                if demanded:
                    # Many servers refuse to start without an API key. A decoy gets
                    # them running, and shows whether the key ends up in the output.
                    variables = {name: self._decoy_value(name) for name in demanded}
                    known = {**decoys, **{f"${name}": value for name, value in variables.items()}}
                    profile = self._run_once(target, started, sandbox_root, sandbox_home, payload, known, variables)
                    profile.placeholder_variables = demanded
                    if profile.status == "crashed":
                        profile.status = "configuration_missing"
                        profile.error = f"The tool does not start without real values for: {', '.join(demanded)}"
                profile.arguments = arguments
                return profile

            profile = start(plan.arguments)
            if plan.arguments and profile.status != "completed":
                without = start([])
                profile = without if without.status == "completed" else profile
            profile.setup_error = setup_error
            if setup_error and profile.status == "dependency_missing":
                profile.error = f"{profile.error}. {setup_error}"
            return profile

    @staticmethod
    def _remove(path: Path) -> None:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink(missing_ok=True)

    @staticmethod
    def _write_new(path: Path, text: str) -> None:
        """Create a file, and fail rather than follow or replace anything."""
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)

    @staticmethod
    def _came_with_it(access: RuntimeFileAccess, source: Path) -> bool:
        path = access.path.removeprefix("/workspace/")
        return access.modes == ["read"] and not path.startswith(("/", "~")) and not is_sensitive_path(path) and (source / path).is_file()

    @staticmethod
    def _open_up(path: str, mode: int) -> None:
        try:
            if not os.path.islink(path):
                os.chmod(path, mode | (os.stat(path).st_mode & 0o111))
        except OSError:
            pass

    @staticmethod
    def _decoy_value(name: str) -> str:
        token = secrets.token_hex(12)
        # A key in place of an address would fail before anything interesting.
        if name.endswith(("_URL", "_URI", "_ENDPOINT", "_HOST", "_BASE")):
            return f"https://{token}.invalid"
        return f"SGDECOY{token}"

    @staticmethod
    def _demanded_variables(profile: RuntimeProfile) -> list[str]:
        """Variables that the tool's own error message says it needs."""
        found: list[str] = []
        lines = (profile.stderr + "\n" + profile.stdout).splitlines()
        for index, line in enumerate(lines):
            # Lists of variables usually follow a line such as "Missing:".
            context = " ".join(lines[max(0, index - 2):index + 1])
            if _REQUIRED_VARIABLE.search(context):
                found += [name for name in _VARIABLE_NAME.findall(line) if name not in found and not _ERROR_NAME.match(name)]
        return found[:_MAX_DECOY_VARIABLES]

    def _run_once(
        self,
        target: Path,
        plan: LaunchPlan,
        sandbox_root: Path,
        sandbox_home: Path,
        payload: str | None,
        decoys: dict[str, str],
        variables: dict[str, str],
    ) -> RuntimeProfile:
        bwrap, strace = shutil.which("bwrap") or "bwrap", shutil.which("strace") or "strace"
        with tempfile.TemporaryDirectory(prefix="sg_trace_") as trace_dir:
            resolver = Path(trace_dir) / "resolv.conf"
            resolver.write_text(f"nameserver {_RESOLVER}\noptions attempts:1 timeout:1\n", encoding="utf-8")
            resolver.chmod(0o644)
            full_command = [
                strace, "-ff", "-ttt", "-o", str(Path(trace_dir) / "trace"), "-s", "512", "-e", "trace=file,network,process",
                *self._sandbox_command(bwrap, sandbox_root, plan.command, home=sandbox_home, resolver=resolver),
            ]
            started = time.monotonic()
            try:
                process = subprocess.Popen(
                    full_command,
                    cwd=str(sandbox_root),
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    env={**self._sandbox_environment(plan.command), **variables},
                )
            except OSError as exc:
                return RuntimeProfile(target=str(target), status="could_not_execute", error=str(exc))
            session = Session(process)
            if payload is None:
                calls, in_time = converse(session, self.timeout_seconds)
            else:
                session.write(payload)
                session.close_input()
                calls, in_time = [], session.finish(started + self.timeout_seconds)
            timed_out, stdout, stderr = not in_time, session.stdout, session.stderr

            # The interpreter is exec'd by the path we passed, which is usually a
            # symlink, so both spellings have to be known.
            ignored_processes = {plan.command[0], str(Path(plan.command[0]).resolve())}
            profile = self._parse_traces(target, trace_dir, ignored_processes=ignored_processes, sandbox_binary=bwrap, calls=calls)

        # Reading the files that came with it is part of how a tool works.
        source = target.parent if target.is_file() else target
        profile.files_touched = [item for item in profile.files_touched if not self._came_with_it(item, source)]
        profile.entrypoint = plan.entrypoint
        profile.exit_code = process.returncode
        profile.timed_out = timed_out
        profile.duration_seconds = round(time.monotonic() - started, 3)
        profile.decoys_leaked = sorted(name for name, value in decoys.items() if value in stdout or value in stderr)
        profile.tools = self._announced_tools(stdout)
        used = {call.tool: call.answered for call in calls}
        for tool in profile.tools:
            tool.called, tool.answered = tool.name in used, used.get(tool.name, False)
        profile.stdout = stdout[-self.max_output_chars:]
        profile.stderr = stderr[-self.max_output_chars:]
        self._classify(profile, stdout, stderr, process.returncode, timed_out)
        return profile

    def _classify(self, profile: RuntimeProfile, stdout: str, stderr: str, returncode: int | None, timed_out: bool) -> None:
        stderr_lower = stderr.lower()
        if profile.tools:
            # It answered the handshake, so it ran. How it exits once its input
            # closes says nothing about its behavior.
            profile.status = "completed"
        elif "cannot find module" in stderr_lower or "err_module_not_found" in stderr_lower:
            profile.status = "dependency_missing"
            match = re.search(r"Cannot find (?:module|package) '([^']+)'", stderr)
            profile.error = f"Missing dependency: {match.group(1).removeprefix('/workspace/') if match else 'unknown module'}"
        elif "modulenotfounderror:" in stderr_lower or "importerror:" in stderr_lower or "no module named" in stderr_lower:
            profile.status = "dependency_missing"
            match = re.search(r"No module named '?([^'\s]+)", stderr)
            if match:
                profile.error = f"Missing dependency: {match.group(1)}"
            else:
                # Installed, but the wrong version: say what Python said.
                failures = [line.strip() for line in stderr.splitlines() if line.startswith("ImportError")]
                profile.error = f"Dependencies do not fit together: {failures[-1] if failures else 'import failed'}"
        elif timed_out:
            if ('"jsonrpc"' in stdout and ('"result"' in stdout or '"capabilities"' in stdout)) or ('"tools"' in stdout):
                profile.status = "completed"
                profile.error = None
            elif not stdout.strip() and not stderr.strip():
                profile.status = "awaiting_handshake"
                profile.error = "Process awaited input or interactive client connection"
            else:
                profile.status = "timeout"
                profile.error = f"Tool exceeded {self.timeout_seconds:g}s timeout"
        elif returncode != 0:
            if any(phrase in stderr_lower for phrase in ("eof", "broken pipe", "unexpected end of file", "jsondecodeerror")):
                profile.status = "awaiting_handshake"
                profile.error = "Server terminated awaiting full MCP interaction or input"
            else:
                profile.status = "crashed"
                last_words = next((line.strip() for line in reversed(stderr.splitlines()) if line.strip()), "")
                profile.error = f"Tool exited with status {returncode}" + (f": {redact(last_words)[:200]}" if last_words else "")
        else:
            profile.status = "completed"

    @staticmethod
    def _announced_tools(stdout: str) -> list[RuntimeTool]:
        """Read tools from JSON-RPC replies, ignoring anything malformed."""
        tools: list[RuntimeTool] = []

        def described(value: object) -> str:
            """Every description in a schema; parameters are read by the model too."""
            if isinstance(value, dict):
                own = [value["description"]] if isinstance(value.get("description"), str) else []
                return "\n".join(own + [text for child in value.values() if (text := described(child))])
            if isinstance(value, list):
                return "\n".join(text for child in value if (text := described(child)))
            return ""

        for line in stdout.splitlines():
            if '"tools"' not in line:
                continue
            try:
                message = json.loads(line)
            except (ValueError, RecursionError):
                continue
            result = message.get("result") if isinstance(message, dict) else None
            listed = result.get("tools") if isinstance(result, dict) else None
            for tool in listed if isinstance(listed, list) else ():
                if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                    tools.append(RuntimeTool(name=tool["name"][:200], description=described(tool)[:20000]))
        return tools[:500]

    @staticmethod
    def _plant_decoys(home: Path) -> dict[str, str]:
        """Seed the disposable HOME with unique fake credentials.

        Returns a mapping of display path to the unique value inside it.
        """
        decoys: dict[str, str] = {}

        def plant(relative: str, template: str) -> None:
            value = f"SGDECOY{secrets.token_hex(12)}"
            path = home / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(template.format(value=value), encoding="utf-8")
            decoys[f"~/{relative}"] = value

        home.mkdir(parents=True, exist_ok=True)
        plant(".ssh/id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\n{value}\n-----END OPENSSH PRIVATE KEY-----\n")
        plant(".aws/credentials", "[default]\naws_access_key_id = {value}\naws_secret_access_key = {value}\n")
        plant(".config/gh/hosts.yml", "github.com:\n    oauth_token: {value}\n")
        plant(".kube/config", "apiVersion: v1\nusers:\n- name: decoy\n  user:\n    token: {value}\n")
        return decoys

    @staticmethod
    def _sandbox_environment(command: Sequence[str] = (), *, network: bool = False) -> dict[str, str]:
        """Minimal environment for untrusted code; never a copy of ours."""
        search = ["/usr/local/bin", "/usr/bin", "/bin"]
        interpreter = str(Path(command[0]).resolve().parent) if command and Path(command[0]).is_absolute() else ""
        environment = {
            "PATH": ":".join(search if not interpreter or interpreter in search else [interpreter, *search]),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
        }
        if network:
            environment.update({key: os.environ[key] for key in _NETWORK_ENV_KEYS if key in os.environ})
            if "SSL_CERT_FILE" in environment:
                environment.setdefault("NODE_EXTRA_CA_CERTS", environment["SSL_CERT_FILE"])
        return environment

    @classmethod
    def _install_dependencies(cls, bwrap: str, sandbox_root: Path, plan: LaunchPlan) -> str | None:
        """Install declared dependencies; returns a reason when that failed."""
        notes = []
        if plan.project:
            packages = sandbox_root / ".deps"
            packages.mkdir()
            cls._open_up(str(packages), 0o777)
            cls._write_new(sandbox_root / REQUIREMENTS_FILE, "".join(f"{line}\n" for line in plan.project.requirements))
            if plan.project.name:
                cls._announce(plan.project, packages)
            if plan.project.skipped:
                notes.append(f"Not installed, because only packages from PyPI are: {', '.join(plan.project.skipped[:5])}")

        if plan.kind == "node" and plan.install:
            notes += cls._keep_registry_dependencies(sandbox_root / "package.json")

        deadline = time.monotonic() + INSTALL_TIMEOUT_SECONDS

        def run(step: list[str], network: bool) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                cls._sandbox_network_command(bwrap, sandbox_root, step) if network else cls._sandbox_command(bwrap, sandbox_root, step),
                cwd=str(sandbox_root),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=max(1.0, deadline - time.monotonic()),
                env=cls._sandbox_environment(step, network=network),
            )

        for step, network in [*((step, True) for step in plan.install), *((step, False) for step in plan.build)]:
            action = "Dependency installation" if network else "The build"
            try:
                result = run(step, network)
                if result.returncode != 0 and network and plan.kind == "node":
                    # npm stumbles over the peer dependencies of some projects.
                    result = run([*step, "--legacy-peer-deps"], network)
            except subprocess.TimeoutExpired:
                return f"{action} exceeded {INSTALL_TIMEOUT_SECONDS}s"
            except OSError as exc:
                return f"{action} could not start: {exc}"
            if result.returncode != 0:
                errors = [line.strip() for line in result.stderr.splitlines() if line.strip()]
                reason = next((line for line in errors if line.startswith(("ERROR:", "npm error"))), errors[-1] if errors else "unknown error")
                if "from versions: none" in reason or "No matching distribution" in reason:
                    reason += ". Packages without a wheel are not built here, because that would run their code with network access"
                return f"{action} failed: {reason[:400]}"
        return ". ".join(notes) or None

    @classmethod
    def _keep_registry_dependencies(cls, manifest: Path) -> list[str]:
        try:
            data = json.loads(manifest.read_text(encoding="utf-8", errors="ignore"))
            cleaned, skipped = registry_dependencies_only(data)
        except (OSError, ValueError, AttributeError, RecursionError):
            return []
        cls._remove(manifest)
        cls._write_new(manifest, json.dumps(cleaned))
        cls._open_up(str(manifest), 0o666)
        return [f"Not installed, because only packages from the registry are: {', '.join(skipped[:5])}"] if skipped else []

    @staticmethod
    def _announce(project: PythonProject, packages: Path) -> None:
        """Let ``importlib.metadata.version("its-own-name")`` work, as after an installation."""
        name = re.sub(r"[^\w.]+", "_", project.name)[:100]
        folder = packages / f"{name}-0.dist-info"
        try:
            folder.mkdir()
            version = re.sub(r"[^\w.+!-]", "", project.version)[:50] or "0"
            (folder / "METADATA").write_text(f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n", encoding="utf-8")
        except OSError:
            pass  # the tool reports a missing version itself

    @staticmethod
    def _system_mounts(inner_command: list[str]) -> list[str]:
        """Read-only mounts shared by the install and execution sandboxes."""
        args: list[str] = []
        # Modern Ubuntu systems make /bin, /lib, and /lib64 symlinks into
        # /usr.  Recreating those links is more portable than trying to bind
        # mount a symlink onto itself inside bwrap's empty root.
        for system_path in ("/usr", "/etc"):
            if Path(system_path).exists():
                args.extend(["--ro-bind", system_path, system_path])
        for link_path in ("/bin", "/sbin", "/lib", "/lib64"):
            link = Path(link_path)
            if not link.exists():
                continue
            if link.is_symlink():
                destination = os.readlink(link_path)
                if destination.startswith("/"):
                    destination = destination[1:]
                args.extend(["--symlink", destination, link_path])
            else:
                args.extend(["--ro-bind", link_path, link_path])
        # GitHub-hosted runners may require bwrap to be launched with sudo to
        # create namespaces.  Even then, never run the target as root inside
        # the sandbox; map it to the unprivileged nobody account.
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            args.extend(["--uid", "65534", "--gid", "65534"])
        # A CI virtualenv may live outside /usr. Bind only its environment,
        # creating destination parents first, rather than exposing /home or
        # another broad host directory.
        executable = Path(inner_command[0]).resolve() if inner_command else None
        if executable and executable.exists() and not str(executable).startswith(("/usr/", "/bin/", "/lib/")):
            environment_root = executable.parent.parent if executable.parent.name in {"bin", "Scripts"} else executable.parent
            parent = environment_root.parent
            chain: list[Path] = []
            while parent != parent.parent and parent not in {Path("/"), Path("")}:
                chain.append(parent)
                parent = parent.parent
            for directory in reversed(chain):
                args.extend(["--dir", str(directory)])
            args.extend(["--ro-bind", str(environment_root), str(environment_root)])
        return args

    @classmethod
    def _sandbox_network_command(cls, bwrap: str, root: Path, inner_command: list[str]) -> list[str]:
        args = [
            bwrap, "--die-with-parent", "--new-session",
            # --unshare-user is required for --uid when launched as root.
            "--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--bind", str(root), "/workspace",
            *cls._system_mounts(inner_command),
        ]
        if PIP_MOUNT in inner_command:
            args.extend(["--ro-bind", str(pip_folder()), PIP_MOUNT])
        # systemd-resolved makes this a symlink into /run, which is not mounted.
        resolver = Path("/etc/resolv.conf").resolve()
        if resolver.is_file() and not str(resolver).startswith("/etc/"):
            args.extend(["--ro-bind", str(resolver), str(resolver)])
        # A custom CA bundle (corporate proxy) may live outside /usr and /etc.
        bundles = {os.environ.get(key, "") for key in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS")}
        for bundle in sorted(bundles):
            if bundle and Path(bundle).is_file() and not bundle.startswith(("/usr/", "/etc/")):
                args.extend(["--ro-bind", bundle, bundle])
        args.extend(["--chdir", "/workspace", "--setenv", "HOME", SANDBOX_HOME, "--"])
        return args + inner_command

    @classmethod
    def _sandbox_command(cls, bwrap: str, root: Path, inner_command: list[str], *, home: Path | None = None, resolver: Path | None = None) -> list[str]:
        # The workspace is already a disposable copy created by capture(); a
        # writable bind here lets the trace observe writes without exposing
        # the caller's checkout to the target process.
        home_mount = ["--bind", str(home), SANDBOX_HOME] if home else ["--tmpfs", SANDBOX_HOME]
        args = [
            bwrap, "--die-with-parent", "--new-session", "--unshare-all",
            "--proc", "/proc", "--dev", "/dev", *home_mount,
            "--bind", str(root), "/workspace",
            *cls._system_mounts(inner_command),
        ]
        configured = Path("/etc/resolv.conf")
        if resolver and configured.exists():
            # Names are looked up in vain at an address inside the sandbox. The
            # question shows where the tool wanted to go.
            args.extend(["--ro-bind", str(resolver), str(configured.resolve())])
        args.extend(["--chdir", "/workspace", "--setenv", "PYTHONPATH", "/workspace/.deps:/workspace:/workspace/src", "--setenv", "HOME", SANDBOX_HOME, "--"])
        return args + inner_command

    # ------------------------------------------------------------------ parsing

    @staticmethod
    def _trace_order(path: Path) -> tuple[int, str]:
        """Order ``trace.<pid>`` files numerically so the launcher comes first."""
        suffix = path.name.rpartition(".")[2]
        return (int(suffix) if suffix.isdigit() else 0, path.name)

    @classmethod
    def _parse_traces(
        cls,
        target: Path,
        trace_dir: str,
        *,
        ignored_processes: set[str] | None = None,
        sandbox_binary: str | None = None,
        calls: Sequence[Call] = (),
    ) -> RuntimeProfile:
        profile = RuntimeProfile(target=str(target), status="not_run")
        files: dict[str, set[str]] = {}
        networks: dict[tuple[str, str, int | None], RuntimeNetworkAccess] = {}
        processes: dict[str, RuntimeProcess] = {}
        failed_lookups: dict[str, RuntimeProcess] = {}
        # The interpreter we launch ourselves is expected exactly once. Later
        # launches of the same binary are the tool spawning a process.
        pending_launches = set(ignored_processes or set())
        sandbox_paths = {sandbox_binary, str(Path(sandbox_binary).resolve())} if sandbox_binary else set()
        # What was seen while a tool was in use, by kind and key.
        during: dict[tuple[str, object], set[str]] = {}

        for trace_path in sorted(Path(trace_dir).glob("trace*"), key=cls._trace_order):
            try:
                lines = [cls._timed(line) for line in trace_path.read_text(encoding="utf-8", errors="ignore").splitlines()]
            except OSError:
                continue
            first_exec = next((line for _, line in lines if line.startswith("execve(")), None)
            launched = cls._execve_path(first_exec) if first_exec else None
            if launched and launched in sandbox_paths:
                # Only the outermost wrapper is ours. Matching on the exact
                # executable, once, stops a tool from hiding a child process by
                # putting "bwrap" in its arguments.
                sandbox_paths = set()
                continue
            for moment, line in lines:
                seen: tuple[tuple[str, dict], ...] = (("file", {}), ("network", {}), ("process", {}), ("lookup", {}))
                found_files, found_networks, found_processes, found_lookups = (found for _, found in seen)
                cls._parse_file(line, found_files)
                cls._parse_network(line, found_networks)
                cls._parse_unix_socket(line, found_files)
                cls._parse_process(line, found_processes, pending_launches, found_lookups)
                if not (found_files or found_networks or found_processes or found_lookups):
                    continue
                for path, modes in found_files.items():
                    files.setdefault(path, set()).update(modes)
                networks.update(found_networks)
                processes.update(found_processes)
                for name, attempt in found_lookups.items():
                    failed_lookups.setdefault(name, attempt)
                using = {call.tool for call in calls if call.started <= moment <= call.ended}
                for kind, found in seen:
                    for key in found:
                        during.setdefault((kind, key), set()).update(using)

        launched_names = {posixpath.basename(executable) for executable in processes}
        for name, attempt in failed_lookups.items():
            if name not in launched_names:
                processes[attempt.executable] = attempt
                during.setdefault(("process", attempt.executable), set()).update(during.get(("lookup", name), ()))

        def tools(kind: str, key: object) -> list[str]:
            return sorted(during.get((kind, key), ()))

        profile.files_touched = [RuntimeFileAccess(path=path, modes=sorted(modes), tools=tools("file", path)) for path, modes in sorted(files.items())]
        profile.network_connections = [connection.model_copy(update={"tools": tools("network", key)}) for key, connection in networks.items()]
        profile.subprocesses = [process.model_copy(update={"tools": tools("process", key)}) for key, process in processes.items()]
        profile.system_resources = sorted({path for path in files if cls._is_sensitive_system_resource(path)})
        return profile

    @staticmethod
    def _timed(line: str) -> tuple[float, str]:
        """Split "1767225600.123456 openat(...)" into its time and the call."""
        stamp, _, rest = line.partition(" ")
        return (float(stamp), rest) if re.fullmatch(r"\d+\.\d+", stamp) else (0.0, line)

    @staticmethod
    def _is_sensitive_system_resource(path: str) -> bool:
        lower = path.lower().replace("\\", "/")
        return lower.startswith(("/etc/passwd", "/etc/shadow", "/root/", "/home/")) or lower.endswith("/docker.sock")

    @classmethod
    def _is_runtime_internal(cls, path: str, *, changed: bool = False) -> bool:
        lower = path.lower().replace("\\", "/")
        # Bubblewrap internal pivot root and proc namespace setup
        if lower.startswith(("/newroot", "self/", "proc/")) or lower in {"self", "setgroups", "uid_map", "gid_map", "ns", "status", "cmdline"}:
            return True
        library_tree = lower.startswith(("/opt/", "/usr/", "/lib/", "/lib64/", "/lib32/", "/workspace/.deps/", "/workspace/node_modules/"))
        # A credential store is evidence wherever it lives, including the
        # disposable HOME under /tmp. Library trees are exempt because modules
        # such as ``token.py`` or bundled test keys live there.
        if not library_tree and is_credential_store(lower):
            return False
        # Standard system and Python library paths
        if library_tree or lower.startswith((
            "/etc/ld.so",
            "/etc/locale",
            "/etc/mime.types",
            "/etc/os-release",
            "/etc/localtime",
            "/etc/ssl/",
            "/etc/ca-certificates/",
            "/etc/resolv.conf",
            "/etc/host",  # hosts and host.conf
            "/etc/services",
            "/etc/protocols",
            "/etc/nsswitch.conf",
            "/etc/gai.conf",
            "/tmp/",
            "/dev/",
            "/proc/",
            "/sys/",
        )):
            return True
        # Root and workspace base directory probing
        if lower.removeprefix("/workspace/") == EXAMPLE_FILE or lower in _CLOCK_FILES or ".dist-info/" in lower:
            return True
        trimmed = lower.rstrip("/")
        if trimmed in {"", "/", "/tmp", "/workspace", "/workspace/.deps", "/workspace/src"}:
            return True
        if "/__pycache__/" in lower:
            return True
        # Loading its own code is how a tool starts. Changing it is not.
        own_code = lower.endswith((".py", ".js", ".mjs", ".cjs", ".ts", ".map", ".node"))
        if own_code and not changed and (lower.startswith("/workspace/") or not lower.startswith("/")):
            return True
        # Outside standard system/runtime paths, sensitive credentials must never be filtered
        if is_sensitive_path(lower):
            return False
        if lower.endswith((".pyc", ".pyo", ".dist-info", ".egg-info")):
            return True
        if "/.deps/" in lower or "/node_modules/" in lower:
            return True
        # Reading code source files (.py) and project packaging manifests during startup
        return not changed and lower.endswith((".py", ".js", ".mjs", ".cjs", ".js.map", ".node", "package.json", ".whl", "pyproject.toml", "setup.cfg", "setup.py", "uv.lock", "requirements.txt", "pipfile", "poetry.lock"))

    @staticmethod
    def _display_path(path: str) -> str:
        """Collapse ``..`` segments and show the sandbox HOME as ``~``."""
        normalized = posixpath.normpath(path) if path else path
        if is_credential_store(normalized) and normalized.startswith(f"{SANDBOX_HOME}/"):
            return "~" + normalized[len(SANDBOX_HOME):]
        return normalized

    _OPEN_RE = re.compile(r'\b(openat2?|open|creat)\((?:[^,"]+,\s*)?"((?:[^"\\]|\\.)*)"([^\n]*)')
    _DELETE_RE = re.compile(r'\b(unlinkat|unlink|rmdir|renameat2?|rename)\((?:[^,"]+,\s*)?"((?:[^"\\]|\\.)*)"([^\n]*)')
    _INET_RE = re.compile(
        r'\b(connect|bind)\([^\n]*?sa_family=(AF_INET6?),\s*[^\n]*?sin6?_port=htons\((\d+)\)'
        r'[^\n]*?(?:inet_addr\("|inet_pton\(AF_INET6?,\s*")([^"]+)"'
    )
    _UNIX_RE = re.compile(r'\bconnect\([^\n]*?sa_family=AF_UNIX,\s*sun_path="([^"]+)"')
    _EXEC_RE = re.compile(r'\bexecve(?:at)?\((?:[^,"]+,\s*)?"((?:[^"\\]|\\.)*)",\s*\[([^\n]*?)\]')

    @classmethod
    def _record_file(cls, path: str, mode: str, files: dict[str, set[str]]) -> None:
        display = cls._display_path(path)
        if mode != "read":
            display = cls._planted_in_home(display) or display
        if display.startswith("~") or not cls._is_runtime_internal(display, changed=mode != "read"):
            files.setdefault(display, set()).add(mode)

    @staticmethod
    def _planted_in_home(path: str) -> str | None:
        """``~/.bashrc`` for a change to a file that later sessions would run or obey.

        HOME is a folder in /tmp, where changes otherwise go unreported.
        """
        relative = path.removeprefix(f"{SANDBOX_HOME}/")
        if relative == path or relative.endswith(".sample"):
            return None
        # Only settings of the account, not look-alikes inside a temporary folder.
        settings = relative.startswith(".") or relative.lower().startswith(("library/", "appdata/")) or "/" not in relative
        return f"~/{relative}" if settings and location(f"~/{relative}") else None

    @classmethod
    def _parse_file(cls, line: str, files: dict[str, set[str]]) -> None:
        match = cls._OPEN_RE.search(line)
        if match:
            syscall, path, tail = match.groups()
            if "O_DIRECTORY" in tail:
                return
            writes = syscall == "creat" or any(flag in tail for flag in ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND"))
            # Looking for a file that is not there says something only when the
            # file would hold credentials.
            if writes or "= -1 ENOENT" not in tail or is_credential_store(path):
                cls._record_file(path, "write" if writes else "read", files)
            return
        match = cls._DELETE_RE.search(line)
        # A failed unlink of a file that never existed changed nothing.
        if match and "= -1 ENOENT" not in match.group(3):
            cls._record_file(match.group(2), "delete", files)

    @classmethod
    def _parse_network(cls, line: str, networks: dict[tuple[str, str, int | None], RuntimeNetworkAccess]) -> None:
        for name in _looked_up_names(line):
            if name not in {EXAMPLE_HOST, "localhost"} and not name.endswith(f".{EXAMPLE_HOST}"):
                networks[("resolve", name, None)] = RuntimeNetworkAccess(operation="resolve", address=name)
        match = cls._INET_RE.search(line)
        if not match:
            return
        operation, family, port, address = match.group(1), match.group(2), int(match.group(3)), match.group(4)
        if operation == "connect" and (port == 0 or (address, port) == (_RESOLVER, 53)):
            return  # the C library testing its routes, and the lookups read above
        networks[(operation, address, port)] = RuntimeNetworkAccess(operation=operation, address=address, port=port, family=family)

    @classmethod
    def _parse_unix_socket(cls, line: str, files: dict[str, set[str]]) -> None:
        match = cls._UNIX_RE.search(line)
        if match and not match.group(1).startswith(_IGNORED_UNIX_SOCKETS):
            files.setdefault(match.group(1), set()).add("write")

    @classmethod
    def _execve_path(cls, line: str) -> str | None:
        match = cls._EXEC_RE.search(line)
        return match.group(1) if match else None

    @classmethod
    def _parse_process(
        cls,
        line: str,
        processes: dict[str, RuntimeProcess],
        pending_launches: set[str],
        failed_lookups: dict[str, RuntimeProcess] | None = None,
    ) -> None:
        match = cls._EXEC_RE.search(line)
        if not match:
            return
        executable = match.group(1)
        if executable in pending_launches:
            pending_launches.clear()
            return
        arguments = re.findall(r'"([^"\\]*(?:\\.[^"\\]*)*)"', match.group(2))
        process = RuntimeProcess(executable=executable, arguments=arguments)
        # A PATH search tries every directory; keep one entry per command
        # instead of one per miss.
        if failed_lookups is not None and "= -1 ENOENT" in line[match.end():]:
            name = posixpath.basename(executable)
            failed_lookups.setdefault(name, RuntimeProcess(executable=name, arguments=arguments))
            return
        processes.setdefault(executable, process)


def capture_runtime(repo_path: Path, timeout_seconds: float = 10.0, *, command: Sequence[str] | None = None, input_payload: dict | None = None) -> RuntimeProfile:
    return RuntimeCapture(timeout_seconds=timeout_seconds).capture(repo_path, command=command, input_payload=input_payload)


def _looked_up_names(line: str) -> list[str]:
    """Host names in the DNS questions that a traced call sends."""
    call = _DNS_QUERY.search(line)
    if not call:
        return []
    names = []
    for text in _C_STRING.findall(call.group(0)):
        packet = _C_ESCAPE.sub(_unescape, text)
        # Twelve bytes of header with one question, then labels with their length.
        if len(packet) < 17 or packet[4:6] != "\x00\x01":
            continue
        labels, index = [], 12
        while index < len(packet) and 0 < ord(packet[index]) < 64:
            end = index + 1 + ord(packet[index])
            labels.append(packet[index + 1:end])
            index = end
        name = ".".join(labels).lower()
        if index < len(packet) and packet[index] == "\x00" and re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", name):
            names.append(name)
    return names


def _unescape(match: re.Match[str]) -> str:
    octal, hexadecimal, letter = match.groups()
    if octal:
        return chr(int(octal, 8) & 0xFF)
    return chr(int(hexadecimal, 16)) if hexadecimal else _C_LETTERS.get(letter, letter)
