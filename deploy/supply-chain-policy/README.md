# Supply-chain policy

What may run, and which findings are accepted. The `kubeposture` workflow sends each commit on `main` to KubePosture and opens its proposals here; nothing is decided anywhere else.

- `policy.yaml`: the gate's mode (`learning` or `enforce`), its overrides, the limits per band, and the quarantine `profiles`.
- `components/<name>.yaml`: one tool: `purpose`, `owner`, `charts`, `images`, its accepted findings (`decisions`), optionally `onboarding_until`, `profile`, and `release` / `hold` entries for single digests.
- `global.yaml` (optional): `decisions` that hold for every image.

The format is in KubePosture's `core/policy_file.py`. `TODO` marks what a person has yet to write; it passes while `gate.mode` is `learning` and fails in `enforce`.

## Rules for a change

- A pull request, reviewed by the code owners.
- The `policy` check passes: every file reads, no decision expires past its band's `max_days`, and each decision added or changed has its band's `approvals` on the head commit.
- Limits are the stricter of the change's and `main`'s, so loosening a limit and using it takes two pull requests.

## Setting up

1. Create this repository from the template (or copy these files), private. Replace the team in `CODEOWNERS`.
2. Settings → Actions → General → Workflow permissions: allow GitHub Actions to create pull requests (the `kubeposture` workflow opens KubePosture's proposals with its own `GITHUB_TOKEN`).
3. Repository variable `KUBEPOSTURE_URL`: KubePosture's gate URL. Behind Cloudflare Access: secrets `KUBEPOSTURE_CF_ACCESS_CLIENT_ID` and `KUBEPOSTURE_CF_ACCESS_CLIENT_SECRET`.
4. In KubePosture: `supplyChainPolicy.repo` set to this repository, no `existingSecret` (push mode), and an identity of scope `policy` with `may_record` for `.github/workflows/kubeposture.yml` on `main` in `trustedIdentities`.
5. Run the `kubeposture` workflow: it pushes the policy, then opens one pull request per tool KubePosture learned (at most 10 a run).
6. Add a ruleset on `main`: pull request required, code owner review, the `policy` check required, approvals dismissed on new commits.
7. Run the check locally: `docker run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/x.db -v "$PWD:/policy:ro" ghcr.io/maninweb3/kubeposture:<version> python manage.py check_policy /policy`.

KubePosture's pull requests are opened once and never rewritten: edit them as you would any other. Closing one that KubePosture still has reason to propose brings it back at the next run.
