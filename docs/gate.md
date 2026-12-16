# Release gate

A CI pipeline (for example a registry mirror) sends a release's scan to KubePosture before the release goes anywhere. KubePosture scores each finding in the target environment's context, matches it against the decisions in force, and answers allow or block. An allowed release is tracked as a candidate until it runs, so an open finding shows where its fix is and when it arrives.

## Rule

A finding blocks when its band is in `mirror.block_bands` (Out-of-band only at `mirror.oob_min_severity` or above) and no decision in force covers it at that band.

Context, per image repository, the first that applies:

1. the target environment's workloads that run the repository now (worst band wins);
2. pod specs the pipeline rendered for the release (`workloads`);
3. `mirror.default_context`.

Repositories are compared after `CVE_MIRROR_PREFIXES` is stripped; Docker Hub names get `docker.io/library/`.

## API

Served by the `gate` component ([components.md](components.md)). Bearer: an OIDC token of a `TrustedIdentity` with scope `gate`; only identities with `may_record` write anything.

| Call | Body / query | Answer |
|---|---|---|
| `GET /api/v1/gate/config` | | `config`, `hash`, `scorer_version` |
| `POST /api/v1/gate/evaluate/` | `source`, `kind` (chart, image), `version`, `dry_run`, `break_glass`, `run_url`, `images[{repository, tag, digest, findings[{id, package, installed, fixed, purl, severity}], packages[{name, version, purl}]}]`, `workloads[{kind, name, images, pod_spec}]` | `verdict`, `release`, `blocking[]`, `closes[]`, `images[…findings with band, reasons, unit, blocking, decision, needs_renewal]`, `config_hash`, `scorer_version`. `closes[]` (the target environment's open units the release does not have) only for an identity with `may_record` |
| `POST /api/v1/gate/pushed/` | `source`, `version`, `state` (quarantine, tagged), `due_at` | `release`; 404 if never evaluated |
| `GET /api/v1/gate/report/` | `name`, `version`, `env` | `markdown`: what promoting it closes there, what is new since it was mirrored |

Limits: 200 images, 50 000 findings, 100 000 packages, 500 workloads, a body of `GATE_MAX_BODY_BYTES` (64 MiB). Input is strict: `severity` is one of critical, high, medium, low, info, unknown (absent: unknown); `dry_run` and `break_glass` are booleans; `run_url` is `https://`. Anything else is a 400, so a pipeline never gets an allow for input KubePosture read differently.

## Decisions

A decision covers a vulnerability (all its aliases) in a package, on the repositories it names, across versions, until it expires. Decide in the UI (Gates → candidate), over the read API (`POST /api/v1/cve/decisions/`), or with the MCP tools ([cve-triage.md](cve-triage.md)).

- Package: by purl when the decision and the finding both have one, else by name. Repositories: globs against the canonical name (above).
- In force: the newest approved decision per unit and repository list, until its expiry day (UTC) ends. A renewal that waits for approval does not end the one before it.
- Band: a decision made in KubePosture covers a finding up to the band it was made at. A finding that scores higher later (Out-of-band → Immediate) blocks again and shows `needs_renewal`. Imported decisions have no such limit.
- Who: members of `decisions.roles`, on every path; a band with `approvers: 2` waits for a second member. A request that expired, or that a newer one for the same unit and repositories replaced, can no longer be approved.
- `not_affected` on a deployed unit needs the evidence that makes its class not_affected ([cve-triage.md](cve-triage.md)); on a candidate, the reason.
- `manage.py load_exceptions <file> [--since YYYY-MM-DD]` imports an exceptions file; entries already held are skipped. `--since` only marks the import as a break-glass period's. The export ([cve-triage.md](cve-triage.md)) leaves out decisions without a purl and lists them.

## After the gate

- Candidates' packages are re-matched against OSV after each feed refresh: a CVE published later shows on the candidate (`origin: osv`). Releases judged in the last 120 days, language packages only (the OSV lane's ecosystems); the release's state does not change.
- Fix location of a deployed unit: `in_pipeline` (a newer image without it runs on an environment before the unit's own), `in_mirror` (allowed, not running yet), `blocked`, `upstream`, `none`. A release counts when it is not the version the unit runs and its scan could know the vulnerability: judged after the unit was first seen, or its package list lacks the package or holds a fixed version. ETA: quarantine end plus the soaks of its `promotion` path. Late: ETA after first seen plus the band's `sla`, or that deadline passed with no ETA.
- `prune_stale_data` drops candidates that never reached the mirror 120 days after their last evaluation.

## Configuration

Chart value `gates` (file `GATES_CONFIG_FILE`); shown read-only on the Gates page. Unknown keys are refused.

```yaml
mirror:
  target: prod
  block_bands: [immediate, out_of_band]
  oob_min_severity: ""            # e.g. high
  default_context: {exposed: false, sensitive: false, signals: []}
decisions:
  max_days: {immediate: 7, out_of_band: 30, not_affected: 90}   # empty: the class limits only
  approvers: {immediate: 2}
  roles: [SecEngineer, admin]
sla: {immediate: 2d, out_of_band: 7d, scheduled: 30d, defer: 90d}
promotion:
  default: default
  groups:
    default: [{env: dev, soak: 24h}, {env: staging, soak: 24h}, {env: prod}]
  match: [{images: ["registry.example.com/platform/*"], group: default}]
```

## Metrics

`kubeposture_cve_units{band,cluster,decision,fix,late}` (Immediate and Out-of-band, deployed), `kubeposture_cve_decisions_expiring{band}` (within 7 days), `kubeposture_gate_candidates{state}`, `kubeposture_gate_candidates_blocked_oldest_seconds` (how long the longest-blocked release has been blocked), `kubeposture_gate_break_glass` (1 while a release evaluated in the last 26 h came through break-glass).
