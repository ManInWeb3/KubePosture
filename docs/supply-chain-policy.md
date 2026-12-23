# Supply-chain policy repository

Since 0.7.0 the release rule and every decision live in one git repository, owned by Security (any name; `supply-chain-policy` below). KubePosture learns what runs and proposes changes there by pull request. It never merges: people do.

Layout and format: the template in [`deploy/supply-chain-policy/`](../deploy/supply-chain-policy/README.md) (`policy.yaml`, `components/<name>.yaml`, `global.yaml`, `CODEOWNERS`, the `policy` check, the `kubeposture` workflow).

## Push mode (default)

KubePosture holds no credential for the repository. Its `kubeposture` workflow, on each commit to `main` and hourly:

1. sends the commit's policy files to `POST /api/v1/gate/policy/snapshot/`; KubePosture checks them as the `policy` check does and applies them (a refused commit keeps the previous policy, and the run fails);
2. asks `POST /api/v1/gate/policy/proposals/` for that commit and opens one pull request per proposal with its own `GITHUB_TOKEN`, at most 10 new ones a run. An open pull request is never rewritten; one with nothing left to propose is closed. The `policy` check is started on each new branch (`workflow_dispatch`), since a workflow's own commits start no `pull_request` run.

Set up: the template README's steps. In KubePosture:

```yaml
supplyChainPolicy:
  repo: https://github.com/<org>/supply-chain-policy   # pushes from another repository or ref are refused
trustedIdentities:
  - name: policy-repo
    scope: policy
    issuer: https://token.actions.githubusercontent.com
    audience: kubeposture-gate
    subject: repo:<org>/supply-chain-policy:ref:refs/heads/main
    claims: {workflow_ref: "<org>/supply-chain-policy/.github/workflows/kubeposture.yml@refs/heads/main"}
    may_record: true     # may push the policy; without it, proposals only
```

The workflow calls the gate component: GitHub's runners must reach it.

## Pull mode

KubePosture reads the repository and opens the pull requests itself, from CronJobs. For installs without GitHub Actions. Create one of:

- a GitHub App (not tied to a person, short-lived tokens): permissions Metadata read, Contents read and write, Pull requests read and write; install it on that repository only; generate a private key;
- a fine-grained token with the same permissions on that repository only.

Read-only also works: sync runs, proposals stay paste-ready in the UI, no first commit.

```sh
kubectl -n kubeposture create secret generic kubeposture-policy-repo \
  --from-literal=app-id=123456 --from-literal=installation-id=7890123 \
  --from-file=private-key=app.private-key.pem
# or: --from-literal=token=github_pat_…
```

A Secret with both kinds, or neither, is refused.

```yaml
supplyChainPolicy:
  repo: https://github.com/<org>/supply-chain-policy
  ref: main
  existingSecret: kubeposture-policy-repo   # set: pull mode; pushes are refused
  apiUrl: https://api.github.com     # GitHub Enterprise: https://<host>/api/v3
cronJobs:
  syncPolicy: {enabled: true}        # every 5 min
  proposePolicy: {enabled: true}     # hourly; off by default
```

The sync and propose Jobs need egress to `apiUrl`.

## Commands

| Command | What |
|---|---|
| `check_policy <dir>` | validate a checkout (no database); the repo's `policy` check runs it |
| `sync_policy [--dir <dir>]` | pull mode: load the repo (or a local checkout); a bad file keeps the previous state and fails |
| `init_policy_repo [--out <dir>]` | pull mode: first commit, template + one component file per learned tool; refuses a non-empty repo or directory. Push mode: start from the template; the first run proposes the learned tools |
| `propose_policy [--dry-run]` | pull mode PRs: `renewals/<component>` (expiring within 7 days, finding still present), `proposals/<component>` (draft, `reason: TODO`, findings that block), `sources/<tool>` (learning mode only). Opened once, never rewritten, closed when empty |

## Start-up

1. Deploy with `supplyChainPolicy` set. Importers read Argo CD and Flux objects for chart sources (`learn.gitops`, default true). No repo, an empty repo, or `gate.mode: learning`: nothing blocks; answers list `would_block` and `not_allowed`.
2. Let it learn (Gates → Sources: "Learned, not listed").
3. Push mode: create the repository from the template and run its `kubeposture` workflow; each learned tool comes as its own pull request. Pull mode: `kubectl exec deploy/<web> -- python manage.py init_policy_repo`. Then add the ruleset (template README).
4. Security fills `purpose`/`owner`, fixes `charts: [TODO]`, merges, adds the decisions still needed.
5. `gate.mode: enforce` by PR, once "not listed" is empty and `would_block` holds only real cases.

A new tool later: its component file with `onboarding_until` (≤ `onboarding.max_days`); it passes as in learning until then.

## Rule

A release passes when its chart and images are listed in a component, and no finding blocks. A finding blocks when its band is in `block_bands` (Out-of-band from `oob_min_severity`), no decision covers it, and (ratchet) the target environment does not already run that unit on the same repository. `policy.yaml` `gate:` and a profile's `gate:` override the chart's `gates.mirror` keys.

## Quarantine

KubePosture keeps a ledger of digests (charts: OCI digest, or classic chart by version) from its first sighting (gate call or import). A digest is `quarantined` for its component profile's `cooldown_days`, then `released`. In a component file:

```yaml
profile: internal              # else default_profile
release:                       # early
  - {digest: "sha256:…", reason: hotfix built by CI, owner: platform}
hold:                          # past due; wins over release; ends by itself
  - {digest: "sha256:…", until: 2027-01-10, reason: upstream account compromised}
```

The cooldown applies in learning mode too. Gates → Quarantine shows what is quarantined, "Running, not released", and "Running by tag".

## Callers

- Release CI: `scripts/kp_evaluate.py <trivy.json> --repository … --tag … --digest …` → `POST /api/v1/gate/evaluate/`. Add the release tag only on exit 0.
- Deploy-repo PRs: `helm template … | scripts/kp_check.py --env prod [--chart repo name version [digest]]` → `POST /api/v1/gate/check/`. Per item: `released`, `quarantined`, `held`, `unknown`, `unpinned`, `blocked`.
- Exit codes 0 pass, 1 block or not released, 2 error. Examples: [`examples/github/`](../examples/github/README.md).

Digest pinning is the deploy repo's job (Kargo `tag@digest`, Renovate `pinDigests`; OCI charts by digest). Optional in-cluster check: [`examples/kubernetes/require-digest.yaml`](../examples/kubernetes/require-digest.yaml).

## Break-glass

- Release CI: the gate's `break_glass` flag (recorded, metric `kubeposture_gate_break_glass`).
- Promotion PR: a force merge by the team allowed to bypass the deploy repo's ruleset.

## Metrics

`kubeposture_gate_learning`, `kubeposture_policy_sync_age_seconds` (-1 never), `kubeposture_policy_sync_failing`, `kubeposture_quarantine_running_unreleased{cluster}`, `kubeposture_quarantine_running_by_tag{cluster}`.

## Upgrading to 0.7.1

- Push mode is the default: `supplyChainPolicy.repo` without `existingSecret` no longer needs a credential, renders no sync or propose CronJob, and takes the policy from the repository's `kubeposture` workflow (template `.github/workflows/kubeposture.yml`, an identity of scope `policy`). With `existingSecret`: pull mode, as in 0.7.0.
- Learned tools are proposed one pull request each (`sources/<tool>`); `proposals/learned-sources` is closed at the next run.
- Proposal pull requests are no longer rewritten once open.
- The template's `check.yml` also runs on `workflow_dispatch`: copy it into the repository.

## Upgrading to 0.7.0

- Decisions are no longer made in KubePosture: the decide/approve forms, `POST /api/v1/cve/decisions/`, `load_exceptions`, the exceptions export and the MCP `approve`/`approvals`/`export_exceptions` are gone. The UI and MCP `decide`/`decide_release` give paste-ready YAML for the repo.
- Once a repo is configured, only its decisions count; existing database decisions stop applying. Move the ones still needed into component files first.
- `gates.decisions` is still accepted but unused; limits are in `policy.yaml`.
- Urgency scorer `urgency-v2`: `allowPrivilegeEscalation` alone no longer escalates a band; it needs exposure.
