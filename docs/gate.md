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
| `POST /api/v1/gate/evaluate/` | `source`, `kind` (chart, image), `version`, `dry_run`, `break_glass`, `run_url`, `images[{repository, tag, digest, findings[{id, package, installed, fixed, purl, severity}], packages[{name, version, purl}]}]`, `workloads[{kind, name, images, pod_spec}]` | `verdict`, `mode`, `policy_sha`, `component`, `quarantine{state, until, profile}`, `release`, `blocking[]` (enforce), `would_block[]`, `not_allowed[]`, `closes[]`, `images[…findings with band, reasons, unit, blocking, decision, needs_renewal]`, `config_hash`, `scorer_version`. `closes[]` (the target environment's open units the release does not have) only for an identity with `may_record` |
| `POST /api/v1/gate/pushed/` | `source`, `version`, `state` (quarantine, tagged), `due_at` | `release`; 404 if never evaluated |
| `GET /api/v1/gate/report/` | `name`, `version`, `env` | `verdict` (allow, block, unknown), `mode`, `blocking[]`, `would_block[]`, `markdown`: what promoting it closes there, what is new since it was mirrored, what blocks |
| `POST /api/v1/gate/check/` | `env`, `images[{repository, tag, digest}]`, `charts[{repo, name, version, digest}]` | `verdict`, `mode`, per item `state` (released, quarantined, held, unknown, unpinned, blocked), `until`, `blocking`, `not_allowed`. Records nothing |

Limits: 200 images, 50 000 findings, 100 000 packages, 500 workloads, a body of `GATE_MAX_BODY_BYTES` (64 MiB). Input is strict: `severity` is one of critical, high, medium, low, info, unknown (absent: unknown); `dry_run` and `break_glass` are booleans; `run_url` is `https://`. Anything else is a 400, so a pipeline never gets an allow for input KubePosture read differently.

## Decisions

Decisions come from the supply-chain policy repository ([supply-chain-policy.md](supply-chain-policy.md)); KubePosture only reads them and proposes new ones. A decision covers a vulnerability (all its aliases) in a package, on the repositories it names (or its component's images), until its expiry day (UTC) ends.

- Package: by purl when the decision and the finding both have one, else by name. Repositories: globs against the canonical name (above).
- Band: an entry with `band` covers a finding up to that band; a finding that scores higher later blocks again and shows `needs_renewal`.
- The rule also needs the source listed and applies a ratchet, a learning mode and a quarantine: [supply-chain-policy.md](supply-chain-policy.md#rule).

## After the gate

- Candidates' packages are re-matched against OSV after each feed refresh: a CVE published later shows on the candidate (`origin: osv`). Releases judged in the last 120 days, language packages only (the OSV lane's ecosystems); the release's state does not change.
- Fix location of a deployed unit: `in_pipeline` (a newer image without it runs on an environment before the unit's own), `in_mirror` (allowed, not running yet), `blocked`, `upstream`, `none`. A release counts when it is not the version the unit runs and its scan could know the vulnerability: judged after the unit was first seen, or its package list lacks the package or holds a fixed version. ETA: quarantine end plus the soaks of its `promotion` path. Late: ETA after first seen plus the band's `sla`, or that deadline passed with no ETA.
- `prune_stale_data` drops candidates that never reached the mirror 120 days after their last evaluation.

## Configuration

Chart value `gates` (file `GATES_CONFIG_FILE`); shown read-only on the Gates page. Unknown keys are refused. The policy repo's `gate:` overrides `block_bands`, `oob_min_severity` and `ratchet` (default true). `decisions` is still accepted and unused since 0.7.0.

```yaml
mirror:
  target: prod
  block_bands: [immediate, out_of_band]
  oob_min_severity: ""            # e.g. high
  default_context: {exposed: false, sensitive: false, signals: []}
sla: {immediate: 2d, out_of_band: 7d, scheduled: 30d, defer: 90d}
promotion:
  default: default
  groups:
    default: [{env: dev, soak: 24h}, {env: staging, soak: 24h}, {env: prod}]
  match: [{images: ["registry.example.com/platform/*"], group: default}]
```

## Metrics

`kubeposture_cve_units{band,cluster,decision,fix,late}` (Immediate and Out-of-band, deployed), `kubeposture_cve_decisions_expiring{band}` (within 7 days), `kubeposture_gate_candidates{state}`, `kubeposture_gate_candidates_blocked_oldest_seconds` (how long the longest-blocked release has been blocked), `kubeposture_gate_break_glass` (1 while a release evaluated in the last 26 h came through break-glass).
