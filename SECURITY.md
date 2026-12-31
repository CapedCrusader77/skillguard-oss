# Security

## Reporting a vulnerability in SkillGuard

Please use **Security > Report a vulnerability** on the GitHub page of this repository. If that button is missing, open
an issue that asks for a private contact, without any details.

These are especially valuable:

- A scanned project that runs code on the computer of the person who scans it, without `--verify-runtime`.
- A way out of the runtime sandbox, or access to real files, credentials, or the network from inside it.
- Text in a scanned project that becomes active content in a report, a pull request comment, or the dashboard.
- Access to the dashboard from another website or another user of the computer.

A threat that SkillGuard does not recognize is not a vulnerability. Please open an ordinary issue for it, with the
smallest example that shows it.

## Vulnerabilities found with SkillGuard

Contact the author of the affected project privately first, and allow a reasonable time for a fix. A finding is a reason
to look, not proof.

## What to expect from the sandbox

`--verify-runtime` runs untrusted code and uses the tools it offers. Linux namespaces (bubblewrap) keep it away from your
files, credentials, and network, but the kernel is shared. Dependencies are downloaded in a separate step that has
network access and runs no code of the project. For code that you expect to be hostile, use a virtual machine that you can throw away.
