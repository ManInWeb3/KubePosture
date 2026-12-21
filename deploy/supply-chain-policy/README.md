# Supply-chain policy

What may run, and which findings are accepted. KubePosture reads this repository; nothing here is decided anywhere else.

- `policy.yaml`: the gate's mode (`learning` or `enforce`), its overrides, the limits per band, and the quarantine `profiles`.
- `components/<name>.yaml`: one tool: `purpose`, `owner`, `charts`, `images`, its accepted findings (`decisions`), optionally `onboarding_until`, `profile`, and `release` / `hold` entries for single digests.
- `global.yaml` (optional): `decisions` that hold for every image.

The format is in KubePosture's `core/policy_file.py`. `TODO` marks what a person has yet to write; it passes while `gate.mode` is `learning` and fails in `enforce`.

## Rules for a change

- A pull request, reviewed by the code owners.
- The `policy` check passes: every file reads, no decision expires past its band's `max_days`, and each decision added or changed has its band's `approvals` on the head commit.
- Limits are the stricter of the change's and `main`'s, so loosening a limit and using it takes two pull requests.

## Setting up

1. Replace the team in `CODEOWNERS`.
2. Add a ruleset on `main`: pull request required, code owner review, the `policy` check required, approvals dismissed on new commits. KubePosture's GitHub App (or token owner) is not a bypass actor.
3. Run the check locally: `docker run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/x.db -v "$PWD:/policy:ro" ghcr.io/maninweb3/kubeposture:<version> python manage.py check_policy /policy`.
