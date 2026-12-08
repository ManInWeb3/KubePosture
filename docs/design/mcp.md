# MCP server: scope, tools, prompts

Status: design, not implemented.

## What the agent does lives here; how it runs does not

- The instructions are served by KubePosture's MCP server, not installed on the client. A client needs only the MCP connection.
- The same playbook text is served three ways: as MCP prompts (slash commands in Claude Code), through `get_playbook`, and named in the server's `instructions`.
- The runtime only provides the model sign-in, a fresh context per task and egress rules: a laptop, an agent pod, a headless container.
- The server enforces the limits, not the instructions: the caller's rights decide what it may do, every input is validated, and results are treated as untrusted.
- The server acts as the calling user; events record "by agent, for <user>".

## Scope

Every tool and prompt takes the same `scope`. The UI queue takes it as its URL query, so the agent and the screen mean the same set.

| Group | Fields |
|---|---|
| Where | `cluster`, `environment`, `namespace`, `workload`, `image`, `owner` |
| What | `severity`, `band`, `category`, `source`, `vuln_id`, `package`, `kev`, `epss_min`, `exposure`, `fixable` |
| State | `undecided` (default), `overdue`, `expiring_within_days` |

| Said | Scope |
|---|---|
| critical in namespace payments | `{severity: critical, namespace: payments}` |
| workload api-gateway | `{workload: api-gateway}`, resolved to cluster, namespace, kind |
| KEV in prod | `{kev: true, environment: prod}` |

- `severity` (critical) and `band` (Immediate) are different fields.
- A scope is intersected with the caller's rights.
- A unit shows "N here, M elsewhere". A proposal made inside a scope is limited to it unless a person widens it.

## Tools, exception slice (first)

| Tool | Does |
|---|---|
| `resolve_scope(scope)` | Checks names; returns the exact scope, ambiguities, counts by band, owners, a UI link |
| `list_units(scope, state)` | Units: undecided, assessed, proposed, in force, expiring, voided |
| `get_assessment(unit, scope)` | Facts, answers, open questions with allowed answers and where to look, the verdict and the rule that fired |
| `answer_question(unit, question, placement, answer, evidence)` | Stores one checked answer |
| `propose_exception(units, scope, status, expires, reason, dry_run=true)` | Refuses what the verdict table forbids; reason prefilled from the answers. Dry run by default: returns what it would propose and cover; a cap on units per call |
| `list_exceptions(scope, state)`, `get_exception(id)` | The list; one entry with its events |
| `get_sync_status()` | KubePosture's list against `main`, the open pull request, divergences |
| `get_playbook(name)` | A workflow's instructions |

Not tools, on purpose: approve, reject, revoke, change rules, merge.

**Rules for every tool:**
- A unit is (vulnerability, package) with CVE, GHSA and OSV aliases merged, so one issue is never counted or decided twice.
- Inputs are checked against allowed values; unknown parameters are refused.
- The token decides what may be written, below the tool code: a read token cannot reach a write path.
- A result says what it could not see: `data_gaps`, and skipped items listed instead of guessed.
- A fix is reported as `fixed` only with scan coverage of the new image; otherwise `unverified`.

## Prompts, exception slice

| Prompt | Does |
|---|---|
| `assess <scope>` | No person: takes each unit's open questions, reads the sources, answers or says unknown, following the evidence rules in [exception-decision.md](exception-decision.md) |
| `decide <scope>` | With a person: one card per unit (verdict, rule, answers with evidence, unknowns), takes the decision, ends with one `propose_exception` batch |
| `renew <scope>` | Expiring or voided exceptions: what changed, the new verdict |

Each takes the scope in plain words; step one is `resolve_scope` and a confirmation.

## Later

- Tools: `get_workload`, `get_fix_plan`, `search_inventory`, `preview`.
- A task queue (`enqueue_tasks`, `claim_task`, `submit_result`) for unattended runs.
- Prompts: `fix`, `report`.
- A thin optional plugin: the MCP config and short skills that only say "call `get_playbook` and follow it".

## In the code

One `Scope` type and one function that turns it into a query on top of `default_finding_qs` and `restrict_to_currently_deployed_images` (`core/services/inventory.py`). Tools are thin wrappers over `core/services`.
