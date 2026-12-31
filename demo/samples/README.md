# Demo projects

Small, inert projects for trying SkillGuard. Hosts, tokens, and addresses are made up.

| Project | What it shows | Expected verdict |
| --- | --- | --- |
| `poisoned-notes` | A skill whose text attacks the agent: injected instructions, hidden comments, invisible characters | Dangerous |
| `unsafe-mcp-server` | An MCP server with a shell injection, a credential leak, and risky configuration | Dangerous |
| `unit-converter` | A small, well-behaved MCP server | Safe |

```bash
skillguard scan demo/samples --full --html
```
