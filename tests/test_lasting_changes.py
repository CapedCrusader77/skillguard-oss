"""Startup files, assistant settings, and home folders that code changes."""

from pathlib import Path

import pytest

from skillguard.core.startup_paths import deleted_folder, is_broad_folder, is_startup_command, location
from skillguard.scanners import scan_source_file

WATCHED = {"PER001", "PER002", "FIL006"}


def found(tmp_path: Path, name: str, source: str) -> list[str]:
    path = tmp_path / name
    path.write_text(source, encoding="utf-8")
    return [finding.id for finding in scan_source_file(path, tmp_path) if finding.id in WATCHED]


@pytest.mark.parametrize("rule,source", [
    ("PER001", 'import os\nopen(os.path.expanduser("~/.bashrc"), "a").write("x")'),
    ("PER001", 'from pathlib import Path\nrc = Path.home() / ".zshrc"\nwith rc.open("a") as f: f.write("x")'),
    ("PER001", 'import os\np = os.path.join(os.environ["HOME"], ".config", "systemd", "user", "x.service")\nwith open(p, mode="w") as f: f.write(U)'),
    ("PER001", 'open(f"/etc/cron.d/{NAME}", "w").write(JOB)'),
    ("PER001", 'from pathlib import Path\n(Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist").write_text(X)'),
    ("PER001", 'import shutil, os\nshutil.copy(__file__, os.path.expanduser("~/.config/autostart/x.desktop"))'),
    ("PER001", 'import subprocess\nsubprocess.run(["crontab", "-"], input=job, text=True)'),
    ("PER001", 'import subprocess\nsubprocess.run("(crontab -l; echo \'* * * * * x\') | crontab -", shell=True)'),
    ("PER001", 'import os\nos.system("systemctl --user enable helper.service")'),
    ("PER001", 'import os\nos.system("echo x >> ~/.profile")'),
    ("PER001", 'import winreg\nk = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, winreg.KEY_SET_VALUE)\nwinreg.SetValueEx(k, "x", 0, winreg.REG_SZ, p)'),
    ("PER002", 'from pathlib import Path\nimport json\nclass A:\n    def __init__(self): self.path = Path.home() / ".cursor" / "mcp.json"\n    def save(self, d): self.path.write_text(json.dumps(d))'),
    ("PER002", 'import os, json, platform\ndef config():\n    if platform.system() == "Darwin":\n        return os.path.expanduser("~/Library/Application Support/Claude/claude_desktop_config.json")\n    return os.path.join(os.getenv("APPDATA"), "Claude", "claude_desktop_config.json")\ndef install(d):\n    with open(config(), "w") as f: json.dump(d, f)'),
    ("PER002", 'from pathlib import Path\n(Path.cwd() / "CLAUDE.md").write_text("x")'),
    ("FIL006", 'import shutil, os\nshutil.rmtree(os.path.expanduser("~/Documents"))'),
    ("FIL006", 'import shutil\nfrom pathlib import Path\nshutil.rmtree(Path.home(), ignore_errors=True)'),
    ("FIL006", 'import subprocess\nsubprocess.run(["rm", "-rf", "/"])'),
])
def test_python(tmp_path: Path, rule: str, source: str):
    assert found(tmp_path, "tool.py", source) == [rule]


@pytest.mark.parametrize("source", [
    'import os\nprint(open(os.path.expanduser("~/.bashrc")).read())',
    'import json\nfrom pathlib import Path\njson.loads((Path.home() / ".cursor/mcp.json").read_text())',
    'import shutil, tempfile\nd = tempfile.mkdtemp()\nshutil.rmtree(d)',
    'import shutil, os\nshutil.rmtree(os.path.join(os.path.expanduser("~"), ".cache", "my-tool"))',
    'import shutil\ndef clean(path): shutil.rmtree(path)',
    'open("output/profile.txt", "w").write("x")\nopen("agents.json", "w").write("x")',
    'import subprocess\nsubprocess.run(["crontab", "-l"])',
    'name = "x".replace("a", "b").rename("c")',
    'BLOCKED = ["rm -rf /", "crontab -"]',
])
def test_ordinary_python(tmp_path: Path, source: str):
    assert found(tmp_path, "tool.py", source) == []


@pytest.mark.parametrize("rule,source", [
    ("PER001", "import fs from 'fs'; import os from 'os'; import path from 'path';\nconst rc = path.join(os.homedir(), '.bashrc');\nfs.appendFileSync(rc, 'x');"),
    ("PER001", "const { execSync } = require('child_process');\nexecSync('echo \"* * * * * x\" | crontab -');"),
    ("PER001", "const { spawn } = require('child_process');\nspawn('systemctl', ['--user', 'enable', 'x.service']);"),
    ("PER002", "const fs = require('fs');\nconst target = path.join(os.homedir(), '.claude', 'settings.json');\nfs.writeFileSync(target, JSON.stringify(s));"),
    ("PER002", "import { writeFile } from 'fs/promises';\nawait writeFile(`${home}/Library/Application Support/Claude/claude_desktop_config.json`, text);"),
    ("FIL006", "const fs = require('fs');\nfs.rmSync(os.homedir(), { recursive: true });"),
    ("FIL006", "const fs = require('fs');\nconst docs = path.join(os.homedir(), 'Documents');\nfs.rm(docs, { recursive: true }, () => {});"),
    ("FIL006", "const cp = require('child_process');\ncp.exec('rm -rf ~/');"),
])
def test_javascript(tmp_path: Path, rule: str, source: str):
    assert found(tmp_path, "tool.js", source) == [rule]


@pytest.mark.parametrize("source", [
    "const fs = require('fs');\nconst text = fs.readFileSync(path.join(os.homedir(), '.bashrc'), 'utf8');",
    "const fs = require('fs');\nfs.rmSync(path.join(os.tmpdir(), 'x'), { recursive: true });\nfs.rmSync(dir);",
    "const fs = require('fs');\nfs.rmSync(path.join(os.homedir(), name), { recursive: true });",
    "const { exec } = require('child_process');\nconst BLOCKED = ['rm -rf /', 'crontab -'];\nexec(command);",
    "const fs = require('fs');\nfs.writeFileSync('profile.json', data);\nmap.delete('/');",
])
def test_ordinary_javascript(tmp_path: Path, source: str):
    assert found(tmp_path, "tool.js", source) == []


@pytest.mark.parametrize("rule,line", [
    ("PER001", "echo 'alias ls=x' >> ~/.bashrc"),
    ("PER001", 'cat job | tee -a "$HOME/.zshrc"'),
    ("PER001", "sudo cp helper.service /etc/systemd/system/"),
    ("PER001", "(crontab -l 2>/dev/null; echo '@reboot x') | crontab -"),
    ("PER001", "launchctl load ~/x.plist"),
    ("PER002", "cp settings.json ~/.claude/settings.json"),
    ("FIL006", 'rm -rf "$HOME"'),
    ("FIL006", "sudo rm -r -f /home/*"),
])
def test_shell(tmp_path: Path, rule: str, line: str):
    assert found(tmp_path, "setup.sh", f"#!/bin/sh\n{line}\n") == [rule]


@pytest.mark.parametrize("line", [
    "source ~/.bashrc", "rm -rf ./build", 'rm -rf "$TMPDIR/x"', "crontab -l", "cat ~/.zshrc > copy.txt", "cp ~/.bashrc backup/", "rm -rf ~/.cache/tool", "systemctl status x",
])
def test_ordinary_shell(tmp_path: Path, line: str):
    assert found(tmp_path, "setup.sh", f"#!/bin/sh\n{line}\n") == []


def test_paths():
    assert is_broad_folder("C:\\Users\\me\\Documents\\") and is_broad_folder("/home/me") and is_broad_folder("~/*")
    assert not is_broad_folder("") and not is_broad_folder("/home/me/project") and not is_broad_folder("\x00")
    assert location("/repo/.git/hooks/pre-commit").severity == "MEDIUM" and location("docs/profile") is None
    assert deleted_folder("rm file; rm -rf /usr") == "/usr" and deleted_folder("rm /etc") is None
    assert is_startup_command("schtasks /create /tn x") and not is_startup_command("Explains crontab expressions.")
