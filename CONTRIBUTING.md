# Contributing

```bash
git clone https://github.com/CapedCrusader77/skillguard-oss && cd skillguard-oss
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
ruff check . && pytest
```

The sandbox tests need Linux with `bubblewrap` and `strace`, and skip themselves elsewhere.

## Where things are

| Path | Purpose |
| --- | --- |
| `skillguard/engine.py` | The scan itself. The command line, the dashboard, and the benchmark all call it. |
| `skillguard/core/rules.py` | Every rule: title, severity, why it matters, how to fix it |
| `skillguard/scanners/` | One scanner per language, for single source files |
| `skillguard/analyzers/` | Checks of whole projects: instructions, configuration, dependencies, containers |
| `skillguard/analysis/` | Descriptions compared with behavior, and the sandboxed run |
| `skillguard/reports/` | HTML, terminal, Markdown, SARIF, and JSON |
| `skillguard/web/` | The local dashboard |

## Adding a rule

1. Add it to `skillguard/core/rules.py`. The title says what was found, the description why it matters to someone who
   wants to install the tool, and the remediation what to do.
2. Report it with `make_finding("ABC123", file, line, message)`.
3. Add tests for code that must be found **and** for similar, harmless code that must not be. The second kind matters
   more: people stop reading reports that cry wolf.

Choose the severity by asking what a finding proves. *Critical* is for code with no good explanation. *High* needs an
explanation. *Medium* is worth a look. *Low* only describes a capability.

## Ground rules

- Everything in a scanned project is hostile input. Never import, run, or load configuration from it, and escape it
  before it reaches a terminal, a page, or a comment.
- Something that could not be checked is a finding, not silence.
- The scanner uses few dependencies, because each one is trusted by everyone who runs it.
