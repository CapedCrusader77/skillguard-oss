import json
import subprocess
import shutil
from pathlib import Path
from unittest.mock import patch, MagicMock
import pytest
from typer.testing import CliRunner

from skillguard.app import app
from skillguard.core.github_scanner import (
    is_github_url,
    get_repository_name,
    clone_repository,
    cleanup_repository,
    GitHubScannerError,
    GitNotInstalledError,
    InvalidGitHubURLError,
    CloneFailureError
)

runner = CliRunner()

def test_is_github_url():
    # Valid URLs
    assert is_github_url("https://github.com/user/repo") is True
    assert is_github_url("https://github.com/user/repo.git") is True
    assert is_github_url("http://github.com/user/repo") is True
    assert is_github_url("https://www.github.com/user/repo") is True
    assert is_github_url("git@github.com:user/repo.git") is True
    assert is_github_url("https://github.com/user/repo/") is True

    # Invalid URLs
    assert is_github_url("https://gitlab.com/user/repo") is False
    assert is_github_url("https://github.com/user") is False
    assert is_github_url("not_a_url") is False
    assert is_github_url("https://github.com") is False

def test_get_repository_name():
    assert get_repository_name("https://github.com/user/repo") == "repo"
    assert get_repository_name("https://github.com/user/repo.git") == "repo"
    assert get_repository_name("git@github.com:user/repo.git") == "repo"
    
    with pytest.raises(InvalidGitHubURLError):
        get_repository_name("https://gitlab.com/user/repo")

@patch("shutil.which")
@patch("subprocess.run")
def test_clone_repository_success(mock_run, mock_which):
    mock_which.return_value = "/usr/bin/git"
    mock_run.return_value = MagicMock(returncode=0)
    
    temp_dir = "/tmp/fake_dir"
    res = clone_repository("https://github.com/user/repo", temp_dir)
    
    assert res == Path(temp_dir)
    mock_run.assert_called_once()
    args, kwargs = mock_run.call_args
    assert args[0] == ["git", "clone", "--depth", "1", "https://github.com/user/repo", temp_dir]
    assert kwargs["check"] is True
    # Never hang on a credential prompt or a stalled transfer
    assert kwargs["env"]["GIT_TERMINAL_PROMPT"] == "0"
    assert kwargs["timeout"] > 0

@patch("shutil.which")
def test_clone_repository_git_missing(mock_which):
    mock_which.return_value = None
    
    with pytest.raises(GitNotInstalledError):
        clone_repository("https://github.com/user/repo", "/tmp/fake_dir")

@patch("shutil.which")
@patch("subprocess.run")
def test_clone_repository_failures(mock_run, mock_which):
    mock_which.return_value = "/usr/bin/git"
    
    # Mock network failure
    mock_run.side_effect = subprocess.CalledProcessError(
        returncode=128,
        cmd="git clone ...",
        stderr="fatal: Could not resolve host: github.com"
    )
    with pytest.raises(CloneFailureError) as exc_info:
        clone_repository("https://github.com/user/repo", "/tmp/fake_dir")
    assert "Network failure" in str(exc_info.value)
    
    # Mock private repo / access denied
    mock_run.side_effect = subprocess.CalledProcessError(
        returncode=128,
        cmd="git clone ...",
        stderr="fatal: Repository not found"
    )
    with pytest.raises(CloneFailureError) as exc_info:
        clone_repository("https://github.com/user/repo", "/tmp/fake_dir")
    assert "Failed to access repository" in str(exc_info.value)
    
    # Mock general error
    mock_run.side_effect = subprocess.CalledProcessError(
        returncode=1,
        cmd="git clone ...",
        stderr="fatal: some other git error"
    )
    with pytest.raises(CloneFailureError) as exc_info:
        clone_repository("https://github.com/user/repo", "/tmp/fake_dir")
    assert "Git clone failed: fatal: some other git error" in str(exc_info.value)

@patch("shutil.rmtree")
def test_cleanup_repository(mock_rmtree, tmp_path):
    cleanup_repository(str(tmp_path))
    mock_rmtree.assert_called_once()

@patch("skillguard.sources.clone_repository")
def test_cli_github_scan(mock_clone_repository, tmp_path):
    repo_url = "https://github.com/user/my-cool-repo"

    def clone(url, directory):
        (Path(directory) / "main.py").write_text("print('hello')\n", encoding="utf-8")
        return Path(directory)

    mock_clone_repository.side_effect = clone
    report_file = tmp_path / "report.json"

    result = runner.invoke(app, ["scan", repo_url, "--output", str(report_file)])

    assert result.exit_code == 0
    assert "Repository Source:" in result.stdout
    assert "GitHub" in result.stdout
    assert "Repository URL:" in result.stdout
    assert repo_url in result.stdout
    assert "Repository Name:" in result.stdout
    assert "my-cool-repo" in result.stdout

    mock_clone_repository.assert_called_once()
    # The report names the repository, not the temporary clone, which is gone
    repository = json.loads(report_file.read_text(encoding="utf-8"))["repositories"][0]
    assert (repository["name"], repository["path"]) == ("my-cool-repo", repo_url)
    assert not Path(mock_clone_repository.call_args.args[1]).exists()
