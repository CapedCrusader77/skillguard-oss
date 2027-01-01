# Changelog

## 0.2.0 (unreleased)

A rewrite of most of the scanner, and of everything you see.

### Added

- **Agent threats.** Prompt injection, poisoned tool descriptions, hidden comments, and invisible Unicode in skills,
  tool descriptions, and agent instruction files. Risky MCP configuration, such as servers that always run the newest
  version of a package.
- **Data flow for Python.** Follows API keys to network requests, and tool arguments to shells and `eval`.
- **Lasting changes.** Cron jobs, shell startup files, and services; edits to the settings of AI assistants; deleted home
  and system folders.
- `skillguard audit` checks the MCP servers and skills already installed on the computer.
- `skillguard serve` is a local dashboard with a history and a comparison of scans.
- `scan` accepts `npm:` and `pypi:` packages, archives, and GitHub branches and folders.
- SARIF and Markdown reports, `--fail-on`, `--min-trust`, `--baseline`, `--write-baseline`, `--exclude`, `--config`,
  and `--quiet`. New commands `rules`, `explain`, and `compare`.
- The sandboxed run uses each tool of a server once with made-up arguments, and says which tool caused what. Blocked
  connections are recorded with the host name that the tool asked for.
- The sandbox starts Node.js projects, npm packages, and wheels, with the arguments their README shows. It plants fake
  credentials, and checks the tool descriptions that a server announces.
- Go, Rust, Java, Kotlin, C#, Ruby, PHP, Swift, and shell scripts are scanned.
- Claude can be used for `--ai`.

### Changed

- New HTML report, benchmark page, terminal output, and pull request comment.
- A trust score always lies in the range of its verdict, and the weakest project decides when several are scanned.
- The GitHub Action installs SkillGuard outside the scanned workspace, fails when no report was produced, and has a
  default `trust_threshold` of 60, where "High risk" begins. It was 85.
- `--output` and `--html-output` write their report without `--json` or `--html`.
- Reports hide credentials, and the HTML report shows no absolute paths.
- Promises such as "works offline" and "does not access files" are held against the code. Undocumented environment
  variables are named, and keys that belong to other programs weigh more.
- What only the tests of a project do no longer counts against it, unless other code loads something from them.
- An AI opinion can make a verdict stricter but no longer more lenient.
- GitPython is no longer needed.

### Fixed

- The sandboxed run failed for everyone who had installed SkillGuard in a virtual environment.
- Building the project or its dependencies ran their code with network access. Requirements are now read without running
  anything, and only wheels are installed.
- A small file of repeated words could stall a scan for minutes.
- Contradictory documentation switched off the comparison of files in the sandboxed run.
- Code that deleted the home folder or added a cron job could be rated Safe.
- As root, dependencies were never installed in the sandbox, and the failure was not shown.
- The sandboxed tool could read the environment variables of the calling process.
- Reads of `~/.ssh` were removed from the runtime findings.
- Files that could not be parsed were skipped without a word, and so counted as safe.
- `regex.exec()` and `db.exec()` in JavaScript were reported as commands.
- A folder or README that mentioned SkillGuard, "cli tool", or "static analysis" got a more lenient result.
- The scan of a repository could load Python modules from it when run as a GitHub Action.

Found in review, before release:

- A link planted in a project could make `--verify-runtime` overwrite a file of the person scanning it.
- A pull request could run its own code in the GitHub Action, and a project's `.npmrc` could run a program with network
  access during the sandboxed installation.
- Whole folders could be left out and the result still said Safe: skills without code, hidden folders, scripts without
  an extension, and build output named as `dist/index`. Files that cannot be read are now reported.
- Code could be passed off as a comment, hidden in `tests/`, in a method with a common name, or behind a deeply nested
  or oddly typed configuration file.
- The sandbox did not report changes to startup files in the home directory, and a server that stopped reading could
  hang a run.

## 0.1.0

First release.
