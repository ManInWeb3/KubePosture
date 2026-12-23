# KubePosture Documentation

## Architecture

- [Urgency Decision Tree](urgency-decision-tree.md) — the `score()` function spec: priority bands, decision branches, recompute triggers, default-handling rules, and the editable scoring contract.
- [SSVC Mapping](ssvc-mapping.md) — KubePosture's mapping to SSVC v2.0: which decision points are implemented, which are approximated, where the tool deviates from the spec, and how to read priority labels correctly.
- [Import Pipeline](import-pipeline.md) — design decisions behind the bundle import protocol (Oct 2026): one gzip NDJSON bundle per kind + atomic commit, discard-don't-promote, delete-at-reap, relevance filter instead of age filter, coverage as record-and-alert, timer ordering, why `complete_snapshot` was removed, real anonymised fixtures, rollout checks.
- [Supply-chain detection](supply-chain.md) — SBOM ingest, OSV.dev malicious-package feed, the matcher, purl normalisation.
- [OSV vulnerability lane](osv.md) — SBOMs evaluated against OSV.dev advisories as gap-fill next to Trivy: measured delta, version-range evaluation, finding shape, operations.
- [Data Retention & Pruning](pruning.md) — what `prune_stale_data` deletes, what is kept, safety rules.
- [JWT proxy auth](auth-jwt-proxy.md) — running behind an authenticating reverse proxy.
- [CVE triage over MCP](cve-triage.md) — units, facts, suggested class, answers, paste-ready decisions.
- [Release gate](gate.md) — CI asks before a release ships: scoring in the target context, candidates, fix location and ETA.
- [Supply-chain policy repository](supply-chain-policy.md) — the rule and decisions in git: push mode (the repository's workflow) or pull mode, learning → first proposals → enforce, quarantine, CI callers, upgrading.
- [Components and workload identity](components.md) — web / ingest / gate split, the metrics port, password login, OIDC workload identity, roles from configuration.

## Design (not implemented)

- [Security platform around KubePosture](design/architecture.md) — one definition of "good enough to deploy", the diagram, the stages.
- [Exceptions](design/exceptions.md) — the database as record, `exceptions.yaml` as export, export by pull request, securing it.
- [Exception decision](design/exception-decision.md) — the questions, the image profile, the verdict table.
- [MCP server](design/mcp.md) — scope, tools, prompts; the runtime stays separate.
- [Roadmap](design/roadmap.md) — build order.

## Operations

- [Triaging High-Priority Findings](operations/triage-high-priority-findings.md) — first 30–60 minute runbook when an `Immediate` / `Out-of-Cycle` finding lands. Validate the finding is real, recheck exposure attribution, run the manual applicability check, and deploy short-term mitigations (NetworkPolicy, PodSecurity tightening, WAF rule, ServiceAccount scope reduction) to shrink blast radius before the source fix lands.
- [Batch jobs — memory, /tmp and OOM](operations/batch-jobs-memory.md) — why the enrichment CronJobs OOMed (feeds materialised in Python, not the temp files), the rules that fix it (stream end to end, set operations in SQL, `command.finished peak_rss_mb=` line on every command, requests == limits, bounded disk-backed `/tmp`), how to tell OOMKilled from an ephemeral-storage eviction, and the checklist for a new batch job.
- [Handling Vulnerable Images](operations/handling-vulnerable-images.md) — image-level remediation playbook, split between **internally-developed apps** (patch source, redeploy) and **third-party images** (the 5-step deployer funnel: applicability check → exposure recheck → compensating control → hardened-base swap → time-boxed risk acceptance). Includes `gh` / OSV / cosign commands for looking up applicability against GHSA, OSV.dev, and Chainguard VEX feeds.

## Related (at repo root)

- [CLAUDE.md](../CLAUDE.md) — repo conventions, scanner stack, data model overview, design rules.
- [README.md](../README.md) — project overview.
