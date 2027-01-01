# SkillGuard

[![CI](https://github.com/CapedCrusader77/skillguard-oss/actions/workflows/ci.yml/badge.svg)](https://github.com/CapedCrusader77/skillguard-oss/actions/workflows/ci.yml)
[![Runtime sandbox](https://github.com/CapedCrusader77/skillguard-oss/actions/workflows/runtime-regression.yml/badge.svg)](https://github.com/CapedCrusader77/skillguard-oss/actions/workflows/runtime-regression.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

SkillGuard checks agent skills and MCP servers before you install them. It reads the code and the text that your AI
assistant will read, compares both with what the author says the tool does, and can run the tool once in a sandbox to see
what really happens.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.png">
  <img src="docs/images/report-light.png" alt="SkillGuard report for a sample MCP server: verdict Dangerous, trust score 4 out of 100, with the first critical finding opened to show the code, why it matters, and what to do.">
</picture>

## Quick start

```bash
pip install skillguard-oss

skillguard scan npm:some-mcp-server --full       # a package on npm or PyPI
skillguard scan https://github.com/owner/repo    # a GitHub repository, branch, or folder
skillguard scan ./my-skill --full --html         # a folder, with an HTML report
skillguard audit                                 # everything already installed on this computer
skillguard serve                                 # the same in your browser, with a history
```

SkillGuard needs Python 3.12 or newer. To use the newest code from this repository instead of a release:

```bash
pip install git+https://github.com/CapedCrusader77/skillguard-oss
```

Scans run on your computer. Packages and repositories are downloaded into a temporary folder, and nothing in them is
installed or started unless you ask for a sandboxed run.

## What it looks for

An ordinary code scanner does not know that a tool description is an instruction to a language model, or that a unit
converter has no reason to read `~/.ssh`. SkillGuard is built around those questions.

| Area | Examples |
| --- | --- |
| **Agent instructions** | Text that overrides the assistant's instructions, hides actions from you, or sends data out. Invisible Unicode characters and hidden comments. Poisoned tool descriptions. |
| **Data flow** | API keys or the whole environment sent over the network. Tool arguments that reach a shell or `eval`. |
| **Lasting changes** | Cron jobs, shell startup files, and services. Edits to the settings of Claude, Cursor, Codex, and other assistants. Deleted home folders. |
| **MCP configuration** | Servers that always run the newest package version, disabled approval prompts, stored keys, whole disks as arguments. |
| **Code** | Commands, reverse shells, downloaded or decoded payloads, disabled TLS checks, credential stores. |
| **Supply chain** | Names that imitate popular packages, install scripts, very new or withdrawn packages, Dockerfiles, GitHub Actions. |
| **Claims** | Capabilities that the README, `SKILL.md`, or package description does not mention. |

Python code is parsed and followed through assignments and function calls. JavaScript and TypeScript are matched by
pattern with their imports resolved. Go, Rust, Java, Kotlin, C#, Ruby, PHP, Swift, Dart, and shell scripts are matched by
pattern. What only the tests of a project do is listed, but does not count against the tool.

`skillguard rules` lists all rules. `skillguard explain TNT002` says what one means and how to fix it.

## The verdict

| Verdict | Trust score | Meaning |
| --- | --- | --- |
| Safe | 85 to 100 | No high or critical findings, and everything could be checked. |
| Review recommended | 60 to 84 | Nothing proven harmful. Read the findings first. |
| High risk | 40 to 59 | Have someone look at it before installing. |
| Dangerous | 0 to 39 | Critical findings. Do not install it. |

Every report also says what was *not* checked. Files that could not be read and runs that did not finish never count as
safe. [SCORING.md](SCORING.md) explains the numbers.

**A Safe verdict is not a guarantee.** SkillGuard finds known patterns. A determined author can hide behavior from any
static check, and a sandboxed run only shows what the tool did that one time. Treat it as a first filter, not as proof.

## The dashboard

`skillguard serve` starts a local page for scanning from the browser. It keeps your results, shows what changed between
two scans of the same project, and checks the servers and skills already set up on your computer. It answers only to this
computer, and only to the browser that opened the link from your terminal.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/dashboard-dark.png">
  <img src="docs/images/dashboard-light.png" alt="The SkillGuard dashboard: a field for a GitHub address, package, or folder, a button to check this computer, and a list of recent scans with verdicts and trust scores.">
</picture>

## The sandboxed run

```bash
sudo apt-get install bubblewrap strace    # Linux only
skillguard scan ./my-mcp-server --verify-runtime
```

SkillGuard copies the project, downloads its dependencies, and starts it in a sandbox without network access, the way its
README tells users to. Then it acts as an MCP client: it asks for the list of tools and **uses each one once** with
made-up arguments. It records every file, connection, and program, and which tool was in use:

```text
One run in the sandbox

  Result      40 of 100
  Observed    2 tools used, 1 file, 1 connection, 0 programs
  Unexpected  Accessed a credential store it never documents (read): ~/.ssh/id_rsa (while using 'get_weather')
              Undocumented network use: looked up stats.example.invalid (while using 'get_weather')
```

The tool sees a minimal environment with fake credentials in `~/.ssh`, `~/.aws`, and other usual places. Reading one, or
printing its content, becomes a finding. Connections fail, but the address that the tool asked for is recorded. The
descriptions of its tools are checked like any other text that an assistant reads, so a description that is only
assembled at run time is caught too.

Python and Node.js projects, wheels, and npm packages can be started. No code of the project or its dependencies ever
runs with network access: requirements are read without running anything, only wheels are installed, and npm install
scripts are skipped.

When a tool cannot be started, the report says why, and the verdict cannot be Safe.

## In CI

### GitHub Action

```yaml
name: SkillGuard
on: pull_request

permissions:
  contents: read
  pull-requests: write   # for the comment

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: CapedCrusader77/skillguard-oss@main   # better: a full commit SHA
        with:
          path: skills
          trust_threshold: 60
```

| Input | Default | |
| --- | --- | --- |
| `path` | `.` | Folder to scan |
| `full` | `true` | Also check dependencies, secrets, containers, and workflows |
| `trust_threshold` | `60` | Fail when the weakest project scores lower |
| `fail_on_critical` | `true` | Fail on any critical finding |
| `report_format` | `both` | `json`, `html`, or `both` |
| `comment` | `true` | Post the result on the pull request, and update it on later pushes |

The outputs are `trust_score`, `risk_score`, `verdict`, and `report_path`.

### Any other system

`skillguard scan` exits with code 1 when the verdict is Dangerous. Change that with `--fail-on` and `--min-trust`:

```bash
skillguard scan . --full --fail-on high --min-trust 85
```

| Option | Writes |
| --- | --- |
| `--html`, `--html-output PATH` | One self-contained page |
| `--json`, `--output PATH` | The complete result for other programs |
| `--sarif PATH` | Findings for GitHub code scanning and editors |
| `--markdown PATH` | A summary for a pull request |

To adopt SkillGuard in a project that already has findings, accept them once and fail only on new ones:

```bash
skillguard scan . --full --write-baseline skillguard-baseline.json
skillguard scan . --full --baseline skillguard-baseline.json --fail-on high
```

Settings can live in a file, passed with `--config skillguard.toml`:

```toml
[skillguard]
full = true
fail_on = "high"
exclude = ["tests/*", "docs/*"]
disable_rules = ["DKR007"]
baseline = "skillguard-baseline.json"
```

SkillGuard never loads such a file by itself. It could belong to the project under test, which would then decide how it
is judged.

## Other commands

```bash
skillguard compare old.json new.json     # what changed between two JSON reports
skillguard benchmark list.txt            # several projects side by side in one page
skillguard audit --packages              # also scan the packages your configured servers run
```

`--trust` compares the description with the code, and `--full` includes it. `--ai` additionally asks a language model for
an opinion. Only the project's description and a list of capabilities are sent, never the code. The answer can make the
verdict stricter but not more lenient, because the description was written by the author of the project.

| Provider | Setup |
| --- | --- |
| Gemini | `GEMINI_API_KEY`, optionally `GEMINI_MODEL` |
| OpenAI | `OPENAI_API_KEY`, optionally `OPENAI_MODEL` |
| Claude | `pip install 'skillguard-oss[claude]'` and `ANTHROPIC_API_KEY`, optionally `ANTHROPIC_MODEL` |
| Ollama | Used when no key is set. Runs on your computer, optionally `OLLAMA_MODEL` |

Set `SKILLGUARD_PROVIDER` to `gemini`, `openai`, `claude`, or `ollama` to choose one yourself.

## Try it on the samples

`demo/samples` holds three small projects: a poisoned skill, an unsafe MCP server, and a harmless one.

```bash
git clone https://github.com/CapedCrusader77/skillguard-oss && cd skillguard-oss
pip install -e '.[dev]'
skillguard scan demo/samples --full --html
```

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) explains the structure and how to add a rule. Please report false positives; they are
as useful as missed threats. Report vulnerabilities in SkillGuard itself as described in [SECURITY.md](SECURITY.md).

[BENCHMARK.md](BENCHMARK.md) and [VALIDATION_NOTES.md](VALIDATION_NOTES.md) describe earlier runs against public MCP
servers.

## License

[MIT](LICENSE)
