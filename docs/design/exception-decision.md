# Exception decision: fix, exempt, or not affected

Status: design, not implemented.

For every unit, a (CVE, package) pair, the question is: must we fix it, may we exempt it and for how long, or are we not affected.

**The agent answers fixed questions; code gives the verdict.** No free-text recommendation. The rule table is testable, and the exceptions repo's check applies the same one.

## What code already knows

Severity and CVSS vector (network or local, privileges, user interaction), EPSS, KEV and its due date, the fixed package version, where it runs, internet exposure, privilege signals, environment, earlier decisions, the never-allowed list.

KubePosture stores a summary and reference links of an advisory, not its text.

## Questions

| # | Asked once per | Question | Answer | Source |
|---|---|---|---|---|
| Q0 | Finding | Is the scanner's match right: package, ecosystem, version inside the range, no distro backport | yes / no / unknown | computed: advisory ranges, distro security data |
| Q1 | CVE | Which component, function or feature is vulnerable | text, quote | advisory |
| Q2 | CVE | What must be true for an attack | fixed words, quote | advisory |
| Q3 | Image | Is the package used by what the container runs, or only present | yes / no / unknown | Go: `govulncheck` on the binary; native libraries: linked by the entrypoint binary (ELF `NEEDED`); others: SBOM path, entrypoint |
| Q4 | Image or workload | Is the Q2 condition met here | met / not met / unknown | computed: Q2 against the image profile |
| Q5 | Image | Is there a release with the fix; how big is the upgrade | version, link, patch / minor / major | upstream releases, mirror |
| Q6 | Workload | Is a mitigation in place | yes / no / unknown | manifests |

- An advisory is read once per CVE, not once per finding.
- "Unknown" is always allowed and needs no evidence. A runtime without access to a source answers unknown.
- Any other answer needs evidence: kind, reference (advisory URL, `repo@commit:path#line`, a KubePosture id) and a quote. The server checks the value is allowed, the URL belongs to the advisory, the ids exist.
- Answers are append-only rows with their author. A person's answer overrides an agent's; both are kept.
- Code answers first; a unit whose verdict code can already give never reaches the agent.

## Evidence rules for the agent

Part of the `assess` playbook.

- Answer one question per call, citing evidence; the calls are the audit trace.
- Presence of a package, module, function or string proves the code is there, not that it runs.
- Not found in one search scope is not proof of absence.
- Repeating a claim does not strengthen it. "Likely", "may" and "or similar" are not evidence.
- What cannot be shown is `unknown`, never `not met` or `no`. Unproven stays unknown and goes to a person.
- Every result carries a `data_gaps` list: sources the agent could not reach or questions it could not answer.
- Facts code owns (CVSS, EPSS, KEV, fixed version) come from tools, never from the agent's memory.

## Image profile

A few facts per image, in the same fixed words Q2 uses: what it serves (HTTP, gRPC, TLS), whether it parses untrusted input, what it runs as, which features are on. An agent drafts it from values and manifests; the owner confirms it once, and again on a major upgrade or a config change.

People confirm facts about their software (few, stable), not answers about CVEs (many).

## How "not affected" is trusted

1. **A tool proves it where it can.** For Go packages, `govulncheck` on the image's binary says whether the vulnerable function is in it; for native libraries, whether the entrypoint binary links them. Expect few eliminations: on two operator images it cleared 1 of 104 lines, because the vulnerable functions sit in `net/http`, TLS and HTML parsing that such programs use. Its main value is naming the vulnerable functions present, which Q2 and Q4 then judge.
2. **Q4 is a lookup**, condition against a confirmed profile, not a judgement.
3. **A person checks by risk, plus a sample.** Always: KEV-listed, top band on an internet-exposed workload, anything unknown. From the rest a random share is audited; the measured error rate moves the share.
4. **A wrong answer is bounded.** "Not affected" expires like any exception and is voided when the CVE is KEV-listed, a public exploit appears, or the profile changes.

Later: a second, independent agent answer; fetching the URL to check the quote.

## Verdict table

First matching row wins. Durations are settings.

| # | Condition | Verdict | Longest exception |
|---|---|---|---|
| 0 | Q0 is no, with evidence | False positive | Until the scanner data changes |
| 1 | On the never-allowed list | Remove | None |
| 2 | KEV-listed, and Q4 met or unknown | Fix now | Short, to bridge the rollout |
| 3 | Q3 is no, or Q4 not met, with evidence | Not affected | Band limit |
| 4 | A fixed release exists, patch or minor | Fix | Short, to bridge the rollout |
| 5 | No fixed release, or major only; mitigation in place | Accept | Band limit, or until a fixed release appears |
| 6 | No fixed release, Q4 met, no mitigation, internet-exposed | Mitigate or escalate | Short |
| 7 | A needed answer is unknown | Needs a person | Shows what is missing |

**Workload class.** A workload with cluster-wide permissions or host access (operators, controllers, node agents) gets the next stricter band's limits: a compromise there reaches the whole cluster.

**Rules have a mode:** `apply`, `shadow` (records what it would decide, changes nothing) or `off`. A new or changed rule starts in `shadow`; its matches are reviewed before it applies.

## Evals

Every approved or rejected decision with its answers is a labelled case. A run is scored three ways side by side: unknowns left out, unknowns counted as wrong, unknowns counted as affected. Reporting only one can hide that the agent got more cautious or less complete.

## In the code

Answers as an append-only table; the verdict as one pure function over a rules file (ordered, first match wins) with table-driven tests; the same function behind the UI card and the MCP tool.
