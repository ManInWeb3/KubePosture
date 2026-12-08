# Roadmap: exceptions and the agent surface

Status: plan. Nothing here is built.

First slice, before these steps: triage by hand over MCP ([cve-triage.md](../cve-triage.md)). Units, facts, a suggested class, answers with evidence, decisions, and an exceptions file exported for a pull request opened by hand. The steps below follow once that works.

| # | Step | Gives |
|---|---|---|
| 0 | Paper pilot: answer the questions by hand for a small set of real units | Tests the questions and the verdict table before any code |
| 1 | Band calibration; count units behind the top bands | A queue a person can read |
| 2 | Owner per namespace, default owner per cluster | A finding has someone to go to |
| 3 | Exception record with append-only events and the audit line; propose and approve screens | Decisions live in KubePosture |
| 4 | Assessment answers, image profile, verdict rules with shadow mode, static checks (`govulncheck`, linked libraries, match check) | A computed verdict per unit |
| 5 | `Scope` type and the MCP server, exception slice (`assess`, `decide`, `renew`) | The agent does the reading |
| 6 | Exceptions repo, GitHub App, export job, read-back, divergence alerts | Approved means in force, through a second gate |
| 7 | Trivy converter, PR check, preview API | The same list at merge time |
| 8 | Task queue, remaining tools, fix and report prompts | Unattended runs, help for owners |

Later: a second independent agent answer, a checker on proposals, an agent review of the export pull request.

Optional, decided by the pilot's numbers: runtime evidence of loaded packages (for example Kubescape's relevancy) as a source for Q3, if static checks leave many OS and interpreted-language packages unknown.

## Prior art

- Dependency-Track 5 vulnerability policies: rules with priority, validity window, apply/log mode, file bundle synced all or nothing. Source of the exception record and read-back rules.
- NVIDIA vulnerability-analysis blueprint: deterministic pre-triage, ordered decision steps with a recorded reason per step, evidence rules, evals that keep `unknown` visible. Its bias to "not reachable" when a path is unproven is not taken.
- dtrack-mcp: write allowlist below the tools, dry run and a cap on bulk writes, alias merging.
- Kubescape MCP server: `unverified` instead of a pass without scan coverage.
- Endor Labs agent kit: `data_gaps` in every result, facts only from tools.

Design: [architecture.md](architecture.md), [exceptions.md](exceptions.md), [exception-decision.md](exception-decision.md), [mcp.md](mcp.md).
