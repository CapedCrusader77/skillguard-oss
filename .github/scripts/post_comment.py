"""Post, or update, the SkillGuard comment on a pull request.

Runs inside the GitHub Action with the interpreter that has SkillGuard
installed, so the comment and ``skillguard scan --markdown`` share one renderer.
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from skillguard.reports.markdown_report import COMMENT_MARKER, render_markdown


def gh(*args: str) -> str:
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True).stdout


def find_existing_comment(repository: str, pr_number: int) -> str | None:
    """Id of the comment we posted earlier, so pushes do not pile up comments."""
    output = gh(
        "api", "--paginate", f"repos/{repository}/issues/{pr_number}/comments?per_page=100",
        "--jq", f'.[] | select(.user.type == "Bot") | select(.body | startswith("{COMMENT_MARKER}")) | .id',
    )
    ids = output.split()
    return ids[-1] if ids else None


def main() -> int:
    report_file = Path("report.json")
    if not report_file.exists():
        print("report.json not found; no comment posted.")
        return 1
    body = render_markdown(json.loads(report_file.read_text(encoding="utf-8")))

    event_path = os.environ.get("GITHUB_EVENT_PATH")
    repository = os.environ.get("GITHUB_REPOSITORY")
    if not event_path or not repository:
        print("Not running inside GitHub Actions; printing the comment instead.\n")
        print(body)
        return 0
    event = json.loads(Path(event_path).read_text(encoding="utf-8"))
    pr_number = (event.get("pull_request") or {}).get("number")
    if not pr_number:
        print("This event has no pull request; no comment posted.")
        return 0

    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as handle:
        json.dump({"body": body}, handle)
    try:
        existing = find_existing_comment(repository, int(pr_number))
        if existing:
            gh("api", "-X", "PATCH", f"repos/{repository}/issues/comments/{existing}", "--input", handle.name)
            print(f"Updated the SkillGuard comment on PR #{pr_number}.")
        else:
            gh("api", "-X", "POST", f"repos/{repository}/issues/{pr_number}/comments", "--input", handle.name)
            print(f"Posted the SkillGuard comment on PR #{pr_number}.")
    except subprocess.CalledProcessError as exc:
        print(f"GitHub CLI failed: {(exc.stderr or '').strip()}")
        return 1
    finally:
        os.unlink(handle.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
