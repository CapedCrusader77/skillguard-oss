# Scoring

SkillGuard reports three things that belong together: findings, a trust score from 0 to 100, and a verdict.

## Findings and severity

Each rule has one severity. Findings of the same rule in one project count once, plus 20 percent when it occurs more
than once, so a long project is not punished for repetition.

| Severity | Risk weight | Trust deduction | Meaning |
| --- | ---: | ---: | --- |
| Critical | 25 | 25 | Harmful by any normal reading, such as credentials sent away |
| High | 15 | 15 | Needs an explanation before you install it |
| Medium | none | none | Worth a look; listed separately |
| Low | none | none | Describes what the code can do |

The *risk score* is the sum of the weights. It has no upper limit and serves to order projects.

## Trust score

Six areas start at 100 and lose the deductions above:

* **Code safety, supply chain, secrets, network, containers** are averaged.
* **Agent safety** covers agent instructions and MCP configuration. Its losses are subtracted in full, because text that
  manipulates the assistant undermines everything else.

An area also loses 15 points for a capability that is unusual for the kind of project, such as commands in an MCP
server. The kind comes from the project's files.

## Description and behavior

With `--full` or `--trust`, the description of the project is compared with what the code can do. This has its own score,
which drops for every capability that the description does not mention. An environment variable of the tool's own that is
not documented costs little; a key that belongs to another program, such as `AWS_SECRET_ACCESS_KEY`, costs a lot. The project's trust score is the lowest of three:
the average above, this score when something is not mentioned, and the score of a sandboxed run.

## Verdict

The verdict is the strictest of these:

| Verdict | When |
| --- | --- |
| Dangerous | Any critical finding, or a score below 40 |
| High risk | A score below 60 |
| Review recommended | Any high finding, a score below 85, a mismatch between description and behavior, a file that could not be read, or a sandboxed run that did not finish |
| Safe | None of the above |

The score is then placed in the range of its verdict: Dangerous 0 to 39, High risk 40 to 59, Review recommended 60 to 84,
Safe 85 to 100. A project never shows 95 points next to the word Dangerous. Within one verdict, more problems still mean
a lower score.

When a scan covers several projects, the weakest one sets the verdict and the score that `--min-trust` and the GitHub
Action compare. The average is shown as well.

An opinion from `--ai` can make a verdict stricter, never more lenient.

## Sandboxed run

The run has its own score. It starts at 100, and every finding lowers it:

| Finding | Points | Reason |
| --- | ---: | --- |
| Part of a decoy credential appears in the output | 60 | Proof that the tool reads secrets and passes them on |
| Unexpected write or deletion | 40 | Can change your data or stay behind after the run |
| A tool description that manipulates the assistant | 40 | Only visible at run time when it is assembled there |
| Unexpected read of a credential store | 35 | High-value target even without a write |
| Unexpected system resource | 35 | Devices, `/proc`, and protected system files |
| Unexpected program | 30 | Leaves every restriction that applies to the tool itself |
| Unexpected connection | 25 | Can disclose data, and shows an unmentioned capability |
| Unexpected ordinary read | 12 | Worth knowing, usually harmless |
| Contradicting documentation | 10 | It cannot be told what the author promises |
| Unclear documentation | 5 | Neither allows nor forbids what happened |

"Unexpected" means that neither the documentation nor the description of a tool mentions it. Reading the interpreter,
installed packages, and the project's own files is expected, and so is going to an address or a file that SkillGuard
passed to the tool. Several files of one kind in one folder count once.

A run that did not finish has no score at all. It never counts as a pass, and the verdict cannot be Safe.

This is evidence from one short run with one input, not proof that the tool never does more.
