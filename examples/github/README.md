# GitHub Actions callers of the KubePosture gate

- `kp-release.yml` (app repository): build, push under a build tag, scan with Trivy, `scripts/kp_evaluate.py`; the release tag is added only on exit 0 (allowed and out of quarantine).
- `kp-check.yml` (deploy repository, PRs): `helm template` the changed apps | `scripts/kp_check.py --env prod`; exit 1 fails the check.
- Both send the job's GitHub OIDC token (audience `kubeposture-gate`), or `KUBEPOSTURE_TOKEN`; Cloudflare Access via `CF_ACCESS_CLIENT_ID`/`CF_ACCESS_CLIENT_SECRET`.
- kP trusts one gate identity per workflow (issuer `https://token.actions.githubusercontent.com`):
  - release: may record, pinned to the default branch: `job_workflow_ref` (or `workflow_ref`) = `<org>/<app>/.github/workflows/kp-release.yml@refs/heads/main`;
  - PR check: dry-run only, `workflow_ref` = `<org>/<deploy-repo>/.github/workflows/kp-check.yml@*`.
- Exit codes: 0 pass, 1 block / not released yet, 2 error (`--fail-open`: 0 when kP is down).
