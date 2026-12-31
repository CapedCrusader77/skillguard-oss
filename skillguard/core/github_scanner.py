import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

CLONE_TIMEOUT_SECONDS = 180

_OWNER = r"(?P<{0}owner>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)"
_REPO = r"(?P<{0}repo>[A-Za-z0-9._-]+?)"

# Accepted forms:
#   https://github.com/owner/repo[.git][/]
#   https://github.com/owner/repo/tree/<ref>[/sub/directory]
#   git@github.com:owner/repo[.git]
GITHUB_URL_REGEX = re.compile(
    r"^(?:https?://(?:www\.)?github\.com/" + _OWNER.format("h") + "/" + _REPO.format("h")
    + r"(?:\.git)?(?:/tree/(?P<ref>[A-Za-z0-9._-]+)(?:/(?P<subpath>[^?#]+?))?)?/?"
    + r"|git@github\.com:" + _OWNER.format("s") + "/" + _REPO.format("s") + r"(?:\.git)?/?)$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class GitHubTarget:
    """A repository plus the optional ref and sub-directory named in its URL."""

    owner: str
    repo: str
    clone_url: str
    ref: str | None = None
    subpath: str | None = None

    @property
    def name(self) -> str:
        return PurePosixPath(self.subpath).name if self.subpath else self.repo


class GitHubScannerError(Exception):
    """Base exception for GitHub scanner errors."""
    pass

class GitNotInstalledError(GitHubScannerError):
    """Raised when Git is not installed."""
    pass

class InvalidGitHubURLError(GitHubScannerError):
    """Raised when the provided URL is not a valid GitHub URL."""
    pass

class CloneFailureError(GitHubScannerError):
    """Raised when cloning the repository fails (network, private repo, etc.)."""
    pass

def is_github_url(url: str) -> bool:
    """
    Detect if the given URL is a valid GitHub repository URL.
    """
    return bool(GITHUB_URL_REGEX.match(url))

def parse_github_url(url: str) -> GitHubTarget:
    """Split a GitHub URL into owner, repository, ref and sub-directory."""
    match = GITHUB_URL_REGEX.match(url)
    if not match:
        raise InvalidGitHubURLError(f"Invalid GitHub repository URL: {url}")
    owner = match.group("howner") or match.group("sowner")
    repo = match.group("hrepo") or match.group("srepo")
    if repo in {".", ".."}:
        raise InvalidGitHubURLError(f"Invalid GitHub repository URL: {url}")
    ref, subpath = match.group("ref"), match.group("subpath")
    if ref and ref.startswith("-"):
        raise InvalidGitHubURLError(f"Invalid branch or tag in GitHub URL: {url}")
    if subpath and ".." in PurePosixPath(subpath).parts:
        raise InvalidGitHubURLError(f"Sub-directory may not contain '..': {url}")
    clone_url = f"https://github.com/{owner}/{repo}" if ref else url
    return GitHubTarget(owner=owner, repo=repo, clone_url=clone_url, ref=ref, subpath=subpath)


def get_repository_name(url: str) -> str:
    """
    Extract the repository name from a GitHub URL.
    """
    return parse_github_url(url).repo


def clone_repository(url: str, temp_dir: str) -> Path:
    """
    Shallow-clone a GitHub repository and return the directory to scan.

    For ``/tree/<ref>/<path>`` URLs that is the sub-directory inside the clone.
    """
    target = parse_github_url(url)

    if not shutil.which("git"):
        raise GitNotInstalledError("Git CLI is not installed or not found in system PATH.")

    command = ["git", "clone", "--depth", "1"]
    if target.ref:
        command += ["--branch", target.ref]
    command += [target.clone_url, temp_dir]

    try:
        subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            # A private or misspelled repository would otherwise block forever
            # on an interactive username prompt.
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
    except subprocess.TimeoutExpired:
        raise CloneFailureError(f"Cloning took longer than {CLONE_TIMEOUT_SECONDS} seconds and was stopped.")
    except subprocess.CalledProcessError as e:
        stderr = e.stderr or ""
        # Inspect stderr for user-friendly errors
        if "Could not resolve host" in stderr:
            raise CloneFailureError("Network failure: Could not resolve github.com. Please check your internet connection.")
        elif "Remote branch" in stderr and "not found" in stderr:
            raise CloneFailureError(f"Branch or tag '{target.ref}' does not exist in {target.owner}/{target.repo}.")
        elif any(text in stderr for text in ("Repository not found", "Permission denied", "Authentication failed", "terminal prompts disabled")):
            raise CloneFailureError("Failed to access repository. It may be private, require authentication, or does not exist.")
        else:
            raise CloneFailureError(f"Git clone failed: {stderr.strip()}")

    root = Path(temp_dir)
    if not target.subpath:
        return root
    selected = root / target.subpath
    # A symlink inside the repository must not redirect the scan to the host.
    if not selected.is_dir() or not selected.resolve().is_relative_to(root.resolve()):
        raise CloneFailureError(f"Directory '{target.subpath}' does not exist in {target.owner}/{target.repo}.")
    return selected

def cleanup_repository(temp_dir: str) -> None:
    """
    Safely delete the temporary repository directory, handling read-only files.
    """
    path = Path(temp_dir)
    if not path.exists():
        return
        
    def _onerror(func, filepath, exc_info):
        import stat
        try:
            os.chmod(filepath, stat.S_IWRITE)
            func(filepath)
        except Exception:
            pass
            
    shutil.rmtree(temp_dir, onerror=_onerror)
