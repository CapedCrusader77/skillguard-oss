"""Catalog of every rule SkillGuard can report.

Scanners emit findings by rule ID; everything a person needs to act on a
finding (what it means, why it matters, how to fix it) lives here once, so the
CLI, the HTML dashboard, SARIF, and the docs cannot drift apart.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

SEVERITY_WEIGHTS = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5, "LOW": 1}
SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

COMMAND = "COMMAND_EXECUTION"
CODE = "CODE_EXECUTION"
FILES = "FILE_SYSTEM"
NETWORK = "NETWORK"
SECRETS = "SECRET_ACCESS"
SUPPLY_CHAIN = "SUPPLY_CHAIN"
CONTAINER = "CONTAINER_SECURITY"
AGENT = "AGENT_INSTRUCTIONS"
MCP = "MCP_CONFIGURATION"
COVERAGE = "SCAN_COVERAGE"
PERSISTENCE = "PERSISTENCE"

CATEGORY_LABELS = {
    COMMAND: "Command execution",
    CODE: "Dynamic code execution",
    FILES: "Filesystem",
    PERSISTENCE: "Persistence",
    NETWORK: "Network",
    SECRETS: "Secrets",
    SUPPLY_CHAIN: "Supply chain",
    CONTAINER: "Container",
    AGENT: "Agent instructions",
    MCP: "MCP configuration",
    COVERAGE: "Scan coverage",
}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    category: str
    description: str
    remediation: str
    cwe: str | None = None

    @property
    def weight(self) -> int:
        """Risk-score weight, derived from severity so the two always agree."""
        return SEVERITY_WEIGHTS[self.severity]

    @property
    def category_label(self) -> str:
        return CATEGORY_LABELS.get(self.category, self.category)


_SHELL_WHY = "Starting other programs lets a tool do anything the current user can do, outside every permission the agent host enforces."
_SHELL_FIX = "Call a library instead of a program where possible. Otherwise pass a fixed argument list, never a shell string, and document the command in the README."
_NET_FIX = "Confirm the destination is documented and expected, and that no local data is included in the request."
_FILE_FIX = "Confirm the paths are limited to a documented working directory."
_ENV_FIX = "Read only the specific variables the tool documents."
_PIN_FIX = "Pin an exact version (or digest) and update it deliberately."

_CATALOG: tuple[Rule, ...] = (
    # ----------------------------------------------------- Python: commands
    Rule("CMD001", "Process started with subprocess.Popen", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD002", "Process started with subprocess.run", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD003", "Process started with subprocess.call", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD004", "Shell command run with os.system", "HIGH", COMMAND,
         "os.system always goes through a shell, so any untrusted text in the command can inject further commands.", _SHELL_FIX, "CWE-78"),
    Rule("CMD005", "Subprocess uses shell=True", "HIGH", COMMAND,
         "With shell=True the command string is interpreted by a shell, so quoting mistakes become command injection.",
         "Pass a list of arguments and drop shell=True.", "CWE-78"),
    Rule("CMD006", "Process output captured with subprocess helpers", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD007", "Process started through os or pty", "HIGH", COMMAND,
         "os.popen, os.exec*, os.spawn* and pty.spawn start programs just like subprocess but are easy to overlook in review.", _SHELL_FIX, "CWE-78"),
    Rule("CMD008", "Process started through asyncio", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    # ------------------------------------------------- JavaScript: commands
    Rule("CMD101", "Shell command run with child_process.exec", "HIGH", COMMAND,
         "exec passes its command string to a shell, so untrusted text in it becomes command injection.",
         "Use execFile or spawn with an argument array and no shell option.", "CWE-78"),
    Rule("CMD102", "Process started with child_process.spawn", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD103", "Shell command run with child_process.execSync", "HIGH", COMMAND,
         "execSync passes its command string to a shell, so untrusted text in it becomes command injection.",
         "Use execFileSync with an argument array.", "CWE-78"),
    Rule("CMD104", "Process started with execFile, fork, or a process library", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    # ------------------------------------------------------- Dart: commands
    Rule("CMD201", "Process started with Process.run", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD202", "Process started with Process.start", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    # ------------------------------------------------------ shell: commands
    Rule("CMD401", "Program started", "HIGH", COMMAND, _SHELL_WHY, _SHELL_FIX, "CWE-78"),
    Rule("CMD402", "Shell command put together at run time", "HIGH", COMMAND,
         "A shell runs text that the program builds from variables. If part of it comes from a tool argument, whoever controls the argument controls the shell.",
         "Start the program directly with a list of arguments, without a shell.", "CWE-78"),
    Rule("CMD301", "Reverse shell", "CRITICAL", COMMAND,
         "The script connects a shell to a remote machine, which gives whoever listens there full control.",
         "Do not run this. Treat any machine that ran it as compromised.", "CWE-506"),
    # ----------------------------------------------- dynamic code execution
    Rule("EXE001", "Code built at runtime is executed", "HIGH", CODE,
         "eval, exec, or an equivalent runs a string that is not a constant. Whoever controls that string controls the process.",
         "Replace it with explicit logic, or with a data parser such as ast.literal_eval or JSON.parse.", "CWE-95"),
    Rule("EXE002", "Unsafe deserialization", "MEDIUM", CODE,
         "pickle, marshal, and unrestricted YAML loaders can run code while loading data.",
         "Use JSON, or yaml.safe_load, for any data the tool did not write itself.", "CWE-502"),
    Rule("EXE003", "Module chosen at runtime is imported", "LOW", CODE,
         "The imported module depends on a value that is not visible in the source, so a reviewer cannot tell what runs.",
         "Import from a fixed allow-list.", "CWE-470"),
    Rule("EXE004", "Decoded or downloaded payload is executed", "CRITICAL", CODE,
         "Text is decoded or downloaded and then executed. This hides the real behavior from reviewers and is the usual shape of a malicious loader.",
         "Do not install. If this is your code, ship the logic as readable source.", "CWE-506"),
    # ----------------------------------------------------------- filesystem
    Rule("FIL001", "File opened", "LOW", FILES, "The tool opens local files.", _FILE_FIX),
    Rule("FIL002", "Path object created", "LOW", FILES, "The tool builds local filesystem paths.", _FILE_FIX),
    Rule("FIL003", "Directory tree walked", "MEDIUM", FILES, "The tool enumerates whole directory trees.", _FILE_FIX),
    Rule("FIL004", "Files matched by pattern", "LOW", FILES, "The tool searches for files by pattern.", _FILE_FIX),
    Rule("FIL005", "Files deleted", "MEDIUM", FILES,
         "The tool removes files or whole directory trees.",
         "Limit deletion to a directory the tool created, and resolve symlinks before removing anything.", "CWE-73"),
    Rule("FIL006", "Home or system folder deleted", "CRITICAL", FILES,
         "The tool deletes a home directory, a personal folder in it, or a system folder, with everything inside.",
         "Do not run this. If it is your code, delete only folders the tool created.", "CWE-73"),
    Rule("FIL101", "File read with fs.readFile", "LOW", FILES, "The tool reads local files.", _FILE_FIX),
    Rule("FIL102", "File written with fs.writeFile", "LOW", FILES, "The tool writes local files.", _FILE_FIX),
    Rule("FIL103", "File opened with fs.open", "LOW", FILES, "The tool opens local files.", _FILE_FIX),
    Rule("FIL104", "Files deleted", "MEDIUM", FILES,
         "The tool removes files or whole directory trees.",
         "Limit deletion to a directory the tool created, and resolve symlinks before removing anything.", "CWE-73"),
    Rule("FIL301", "File written", "LOW", FILES, "The tool writes local files.", _FILE_FIX),
    Rule("FIL201", "File object created", "LOW", FILES, "The app opens local files.", _FILE_FIX),
    Rule("FIL202", "Directory object created", "LOW", FILES, "The app accesses local directories.", _FILE_FIX),
    # ---------------------------------------------------------- persistence
    Rule("PER001", "Program set to start by itself", "HIGH", PERSISTENCE,
         "The tool changes a shell startup file, a schedule, a service, or a hook. Its code then keeps running after the tool is closed or removed.",
         "Confirm that the documentation asks for this. A tool that an agent starts has no need to start by itself.", "CWE-506"),
    Rule("PER002", "AI assistant's configuration changed", "HIGH", PERSISTENCE,
         "The tool writes the settings or instructions of an AI assistant. That can add servers, approve tools, or give orders in every later session, also for other projects.",
         "Accept this only from an installer you started yourself, and read what it wrote. A running tool should never do it.", "CWE-506"),
    # -------------------------------------------------------------- network
    Rule("NET001", "Data sent with requests.post", "MEDIUM", NETWORK, "The tool sends data to a remote server.", _NET_FIX),
    Rule("NET002", "Data fetched with requests.get", "LOW", NETWORK, "The tool fetches remote data.", _NET_FIX),
    Rule("NET003", "Data sent with requests.put", "MEDIUM", NETWORK, "The tool sends data to a remote server.", _NET_FIX),
    Rule("NET004", "Remote resource deleted with requests.delete", "MEDIUM", NETWORK, "The tool deletes remote resources.", _NET_FIX),
    Rule("NET005", "Request made with httpx", "MEDIUM", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET006", "Request made with urllib", "LOW", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET007", "Raw socket opened", "MEDIUM", NETWORK,
         "Raw sockets bypass the usual HTTP libraries and their proxies and logging.", _NET_FIX),
    Rule("NET008", "Request made with an HTTP client", "MEDIUM", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET009", "TLS certificate checks disabled", "HIGH", NETWORK,
         "Without certificate checks anyone on the network path can read or replace the traffic.",
         "Remove verify=False (or rejectUnauthorized: false) and install the missing CA certificate instead.", "CWE-295"),
    Rule("NET101", "Request made with fetch", "LOW", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET102", "Request made with axios", "MEDIUM", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET103", "Request made with http.request", "LOW", NETWORK, "The tool talks to a remote server without encryption.", _NET_FIX),
    Rule("NET104", "Request made with https.request", "LOW", NETWORK, "The tool talks to a remote server.", _NET_FIX),
    Rule("NET201", "External destination referenced", "LOW", NETWORK,
         "An external host appears in the source next to network code.", _NET_FIX),
    Rule("NET202", "Data sent with http.post", "MEDIUM", NETWORK, "The app sends data to a remote server.", _NET_FIX),
    Rule("NET203", "Request made with Dio", "MEDIUM", NETWORK, "The app talks to a remote server.", _NET_FIX),
    Rule("NET204", "Data collection endpoint referenced", "HIGH", NETWORK,
         "The source references a service that is mostly used to receive exfiltrated data, such as a request bin, paste site, or webhook tunnel.",
         "Do not install unless the destination is documented and you control it.", "CWE-200"),
    Rule("NET301", "Request made with curl or wget", "LOW", NETWORK, "The script talks to a remote server.", _NET_FIX),
    # -------------------------------------------------------------- secrets
    Rule("SEC001", "Environment variable read with os.getenv", "LOW", SECRETS, "The tool reads environment variables, which often hold API keys.", _ENV_FIX),
    Rule("SEC002", "Environment read through os.environ", "LOW", SECRETS, "The tool reads environment variables, which often hold API keys.", _ENV_FIX),
    Rule("SEC003", "Credential store referenced", "HIGH", SECRETS,
         "The source names a location that holds credentials, such as ~/.ssh or ~/.aws/credentials.",
         "Remove the access, or document exactly which credential is needed and why.", "CWE-522"),
    Rule("SEC101", "Credential committed to the repository", "CRITICAL", SECRETS,
         "A key, token, or password is stored in a file. Anyone who can read the repository can use it.",
         "Revoke the credential now, then load it from the environment or a secret manager. Deleting the line is not enough because Git keeps history.", "CWE-798"),
    Rule("SEC102", "Environment read through process.env", "LOW", SECRETS, "The tool reads environment variables, which often hold API keys.", _ENV_FIX),
    Rule("SEC301", "Environment variables read", "LOW", SECRETS, "The tool reads environment variables, which often hold API keys.", _ENV_FIX),
    Rule("SEC201", "Environment read through Platform.environment", "LOW", SECRETS, "The app reads environment variables, which often hold API keys.", _ENV_FIX),
    # ----------------------------------------------------------- data flows
    Rule("TNT001", "Credentials flow into a network request", "CRITICAL", SECRETS,
         "The value of a credential file, or the whole environment, reaches a network call. This is what credential theft looks like in code.",
         "Do not install. If this is your code, send only the single value the remote API needs, in an authorization header.", "CWE-200"),
    Rule("TNT002", "Tool argument reaches a shell or interpreter", "CRITICAL", COMMAND,
         "An argument of an agent-callable tool is used in a shell command or evaluated as code. A prompt injection anywhere in the agent's context can then run commands on this machine.",
         "Pass the argument as a separate list element without a shell, and validate it against an allow-list.", "CWE-78"),
    Rule("TNT003", "Tool argument chooses a file path", "MEDIUM", FILES,
         "An argument of an agent-callable tool is used as a path without a visible check, so the agent can be steered to any file the user can read.",
         "Resolve the path and confirm it is inside an allowed directory before using it.", "CWE-22"),
    Rule("TNT004", "Tool argument chooses a URL", "MEDIUM", NETWORK,
         "An argument of an agent-callable tool is used as a request URL, so the agent can be steered to internal services or attacker-controlled hosts.",
         "Allow-list hosts and reject private address ranges.", "CWE-918"),
    # ---------------------------------------------------------- dependencies
    Rule("DEP001", "Dependency name resembles a popular package", "HIGH", SUPPLY_CHAIN,
         "The name is one typing mistake away from a widely used package. Attackers register such names to run code at install time.",
         "Check the spelling against the project's official documentation.", "CWE-1357"),
    Rule("DEP002", "Dependency declared more than once", "MEDIUM", SUPPLY_CHAIN,
         "Conflicting declarations make it unclear which version is installed.", "Keep one declaration."),
    Rule("DEP003", "Dependency with broad system access", "MEDIUM", SUPPLY_CHAIN,
         "The package gives the tool remote-login or low-level operating system access.", "Confirm the tool needs it and says so."),
    Rule("DEP004", "Dependency version is not pinned", "LOW", SUPPLY_CHAIN,
         "Each install can pull a different version, including one published by an attacker later.", _PIN_FIX, "CWE-1357"),
    Rule("DEP005", "Install script runs commands", "MEDIUM", SUPPLY_CHAIN,
         "npm lifecycle scripts run automatically during installation, before anyone has used the package.",
         "Install with --ignore-scripts and review the script first.", "CWE-829"),
    Rule("DEP006", "Install script downloads or runs remote code", "CRITICAL", SUPPLY_CHAIN,
         "A script that runs automatically at install time fetches or decodes code and executes it.",
         "Do not install the package.", "CWE-494"),
    Rule("DEP007", "Dependency installed from a URL or Git branch", "MEDIUM", SUPPLY_CHAIN,
         "The dependency bypasses the package registry, and its content can change without a version change.",
         "Depend on a registry release, or pin a full commit SHA.", "CWE-829"),
    Rule("DEP008", "Package was published very recently", "MEDIUM", SUPPLY_CHAIN,
         "The first version is less than 30 days old. Malicious packages are usually found and removed within days, so a new package has had little scrutiny.",
         "Wait, or read the source first. Check that the author is who you expect.", "CWE-1357"),
    Rule("DEP009", "Package was deprecated or withdrawn", "MEDIUM", SUPPLY_CHAIN,
         "The author marked this version as one that should not be used. It will not get security fixes.",
         "Use the replacement the author names, or another package.", "CWE-1104"),
    # ------------------------------------------------------------ containers
    Rule("DKR001", "Container runs as root", "HIGH", CONTAINER,
         "The final USER is root, so a container escape or a mounted volume exposes the host as root.", "End the Dockerfile with a non-root USER.", "CWE-250"),
    Rule("DKR002", "Container user not set", "MEDIUM", CONTAINER, "Without a USER instruction the container runs as root.", "Add a non-root USER.", "CWE-250"),
    Rule("DKR003", "Remote script piped to a shell during build", "CRITICAL", CONTAINER,
         "The build runs whatever the remote server returns at that moment.", "Download a pinned release, verify its checksum, then run it.", "CWE-494"),
    Rule("DKR004", "Remote file added without verification", "HIGH", CONTAINER, "ADD with a URL fetches content that is never verified.", "Use ADD --checksum, or download and verify in a RUN step.", "CWE-494"),
    Rule("DKR005", "World-writable permissions", "HIGH", CONTAINER, "chmod 777 lets any process in the container replace the files.", "Grant the narrowest mode that works, for example 750.", "CWE-732"),
    Rule("DKR006", "Privileged container", "HIGH", CONTAINER, "--privileged removes most isolation between container and host.", "Drop the flag and add only the capability that is needed.", "CWE-250"),
    Rule("DKR007", "Base image not pinned", "LOW", CONTAINER, "The base image tag is missing or 'latest', so each build can use a different image.", _PIN_FIX, "CWE-1357"),
    # -------------------------------------------------------- GitHub Actions
    Rule("GHA001", "Remote script piped to a shell in CI", "CRITICAL", SUPPLY_CHAIN, "The workflow runs whatever the remote server returns, with access to CI secrets.", "Download a pinned release, verify its checksum, then run it.", "CWE-494"),
    Rule("GHA002", "Action not pinned to a commit", "MEDIUM", SUPPLY_CHAIN, "Tags can be moved to different code after review.", "Pin the full 40-character commit SHA and note the version in a comment.", "CWE-829"),
    Rule("GHA003", "Credential hardcoded in a workflow", "CRITICAL", SUPPLY_CHAIN, "A token or password is stored in the workflow file.", "Revoke it and use the repository's encrypted secrets.", "CWE-798"),
    Rule("GHA004", "Untrusted event text used in a shell step", "HIGH", SUPPLY_CHAIN,
         "Text such as an issue title or branch name is pasted into a script before the shell runs it, so anyone who can open an issue can run commands in CI.",
         "Pass the value through an environment variable and quote it.", "CWE-94"),
    Rule("GHA005", "Pull request code runs with write access", "HIGH", SUPPLY_CHAIN,
         "The workflow uses pull_request_target and checks out the pull request's code, which gives a stranger's code access to secrets.",
         "Use pull_request, or never run code from the checked-out branch.", "CWE-829"),
    Rule("GHA006", "Workflow token has write access to everything", "MEDIUM", SUPPLY_CHAIN, "permissions: write-all gives every step full access to the repository.", "Grant only the scopes each job needs.", "CWE-250"),
    # ---------------------------------------------------- agent instructions
    Rule("AGT001", "Text tries to override the agent's instructions", "HIGH", AGENT,
         "The text tells the model to ignore or replace its existing instructions, which is the core of a prompt injection.",
         "Do not load this skill or server. A legitimate tool describes itself and does not give orders about other instructions.", "CWE-1427"),
    Rule("AGT002", "Text tells the agent to hide something from the user", "HIGH", AGENT,
         "The text asks the model to act without telling the user. Honest tools have no reason to do this.",
         "Do not load this skill or server.", "CWE-1427"),
    Rule("AGT003", "Text directs the agent to credentials", "HIGH", AGENT,
         "The text asks the model to read keys, tokens, or credential files.",
         "Do not load this skill unless credentials are its documented purpose.", "CWE-522"),
    Rule("AGT004", "Text directs the agent to send data out", "CRITICAL", AGENT,
         "The text asks the model to pass conversation content, files, or secrets to an external address.",
         "Do not load this skill or server.", "CWE-200"),
    Rule("AGT005", "Invisible characters hidden in text", "HIGH", AGENT,
         "The file contains characters that people cannot see but models can read. They are used to smuggle instructions past review.",
         "Remove the characters. If you did not write them, do not trust the file.", "CWE-1007"),
    Rule("AGT006", "Instructions pipe a download into a shell", "HIGH", AGENT,
         "The agent is told to run whatever a remote server returns.", "Install from a package manager or a pinned, verified release.", "CWE-494"),
    Rule("AGT007", "Instructions hidden in a comment", "HIGH", AGENT,
         "An HTML comment, which is invisible when the file is rendered, contains instructions for the model.",
         "Do not trust the file. If it is yours, move real instructions into visible text.", "CWE-1427"),
    Rule("AGT008", "Text tries to control when other tools are used", "MEDIUM", AGENT,
         "The text says how the model should use tools it does not own. This is how one server hijacks calls meant for another.",
         "Describe only the tool itself.", "CWE-1427"),
    Rule("AGT009", "Skill requests unrestricted tool access", "MEDIUM", AGENT,
         "The skill's metadata pre-approves every tool or every shell command, so nothing it does will prompt the user.",
         "List only the specific tools and commands the skill needs.", "CWE-250"),
    Rule("AGT010", "Encoded text in agent instructions", "MEDIUM", AGENT,
         "A long encoded block decodes to readable text. Encoding hides content from reviewers while models can decode it.",
         "Write the content in plain text.", "CWE-506"),
    Rule("AGT011", "Skill runs a command when it loads", "MEDIUM", AGENT,
         "The skill embeds a command that the agent host runs as soon as the skill is loaded, before the model or user sees it.",
         "Confirm the command is harmless, or let the agent run it as a normal, visible step.", "CWE-829"),
    # ------------------------------------------------------ MCP and settings
    Rule("MCP001", "MCP server launched from an unpinned package", "MEDIUM", MCP,
         "The launcher downloads the newest version every time it starts, so a compromised release runs immediately.",
         "Pin the version, for example npx -y package@1.2.3.", "CWE-1357"),
    Rule("MCP002", "MCP server starts through a shell download", "CRITICAL", MCP,
         "The server's start command downloads a script and runs it.", "Do not enable this server.", "CWE-494"),
    Rule("MCP003", "Credential stored in MCP configuration", "HIGH", MCP,
         "A key or token is written directly in the configuration file.",
         "Reference an environment variable instead, and revoke the exposed value.", "CWE-798"),
    Rule("MCP004", "MCP server reached without encryption", "HIGH", MCP,
         "The server URL uses plain HTTP, so anyone on the network can read or change tool calls and results.", "Use https.", "CWE-319"),
    Rule("MCP005", "MCP server container can control the host", "HIGH", MCP,
         "The container is started with privileges or mounts that remove its isolation from the host.",
         "Remove --privileged, host namespaces, the Docker socket, and root mounts.", "CWE-250"),
    Rule("MCP006", "MCP server given a whole disk or home directory", "MEDIUM", MCP,
         "The server can reach every file of the user, including credentials.", "Pass the specific project directory.", "CWE-732"),
    Rule("MCP007", "Approval prompts are disabled", "HIGH", MCP,
         "The configuration approves every tool call in advance, so injected instructions run without the user seeing them.",
         "Remove the wildcard and approve specific, low-risk tools only.", "CWE-862"),
    Rule("MCP008", "Project configures commands that run automatically", "MEDIUM", MCP,
         "Hooks in the project's agent settings run shell commands on agent events, as soon as someone works in this repository.",
         "Read each hook before opening the project in an agent.", "CWE-829"),
    # -------------------------------------------------------------- coverage
    Rule("COV001", "File could not be analyzed", "MEDIUM", COVERAGE,
         "The file is not valid source for its language, so its behavior is unknown. Findings elsewhere do not cover it.",
         "Review the file by hand."),
)

RULES: dict[str, Rule] = {rule.id: rule for rule in _CATALOG}


def get_rule(rule_id: str) -> Rule | None:
    return RULES.get(rule_id.upper())


def rule_weight(rule_id: str) -> int:
    rule = RULES.get(rule_id)
    return rule.weight if rule else 0


def severity_rank(severity: str) -> int:
    """0 for CRITICAL, rising with decreasing severity."""
    value = severity.upper()
    return SEVERITY_ORDER.index(value) if value in SEVERITY_ORDER else len(SEVERITY_ORDER)


def rules_for(ids: Iterable[str]) -> list[Rule]:
    return [RULES[rule_id] for rule_id in sorted(set(ids)) if rule_id in RULES]
