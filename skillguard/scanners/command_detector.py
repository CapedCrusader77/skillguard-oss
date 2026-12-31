import ast

from skillguard.scanners.python_scanner import BaseDetector

COMMAND_CALLS = {
    "subprocess.Popen": "CMD001",
    "subprocess.run": "CMD002",
    "subprocess.call": "CMD003",
    "os.system": "CMD004",
    "subprocess.check_output": "CMD006",
    "subprocess.check_call": "CMD006",
    "subprocess.getoutput": "CMD006",
    "subprocess.getstatusoutput": "CMD006",
    "os.popen": "CMD007",
    "os.startfile": "CMD007",
    "os.posix_spawn": "CMD007",
    "os.posix_spawnp": "CMD007",
    "pty.spawn": "CMD007",
    "pexpect.spawn": "CMD007",
    "pexpect.run": "CMD007",
    "asyncio.create_subprocess_exec": "CMD008",
    "asyncio.create_subprocess_shell": "CMD008",
    "asyncio.subprocess.create_subprocess_exec": "CMD008",
    "asyncio.subprocess.create_subprocess_shell": "CMD008",
}
COMMAND_CALLS.update({f"os.exec{suffix}": "CMD007" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")})
COMMAND_CALLS.update({f"os.spawn{suffix}": "CMD007" for suffix in ("l", "le", "lp", "lpe", "v", "ve", "vp", "vpe")})

# Calls that always hand their first argument to a shell.
SHELL_CALLS = {
    "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
    "asyncio.create_subprocess_shell", "asyncio.subprocess.create_subprocess_shell",
}


def uses_shell(node: ast.Call) -> bool:
    return any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)


class CommandDetector(BaseDetector):
    """
    Detects program execution through subprocess, os, pty, pexpect and asyncio,
    and the shell=True argument.
    """
    def visit_Call(self, node: ast.Call):
        resolved_name = self.resolve_attribute(node.func)
        rule_id = COMMAND_CALLS.get(resolved_name)
        if rule_id:
            self.report(rule_id, node, f"{resolved_name} detected")
        if uses_shell(node):
            self.report("CMD005", node, "subprocess executed with shell=True")
        self.generic_visit(node)
