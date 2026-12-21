# Components and workload identity

## Components

One image, one Deployment per component; `KUBEPOSTURE_COMPONENT` picks the routes. Chart: `components.split: true`.

| Component | Routes | Service |
|---|---|---|
| `all` (default) | everything | `<fullname>` |
| `web` | UI, read API, admin, login | `<fullname>` |
| `ingest` | `/api/v1/imports/…`, `/api/v1/cluster-metadata/sync/` | `<fullname>-ingest` |
| `gate` | `/api/v1/gate/…` (incl. `gate/policy/…`) | `<fullname>-gate` |

Every component answers `/healthz` and `/readyz`. Expose each Service only to its audience: ingest to the clusters' importers, gate to CI, web to people.

- `monitoring.metricsPort`: `/metrics` only on that port (a second gunicorn listener), never on the app port. Business gauges come from `web` only. Without it, `ingest` and `gate` serve no `/metrics` at all (their app port is reachable from outside the cluster).
- `monitoring.serviceMonitor.metricRelabelings`: the gauges' `cluster` label is the workload's cluster; a scraper that stamps its own `cluster` overwrites it, so rename it here (e.g. to `kp_cluster`).
- `PASSWORD_LOGIN`: `on`, `loopback` (only on a port-forward to the pod: break-glass) or `off`. With SSO in front, use `loopback`.
- `podDisruptionBudget`, `zoneSpread`, `networkPolicy` (`from` per component, `metricsFrom`).

## Workload identity

There are no static tokens. A caller sends an OIDC token its platform signs: a cluster's projected ServiceAccount token, or a CI job's token. KubePosture accepts it when an enabled `TrustedIdentity` of the right scope names its issuer, audience, subject (glob) and claims, and the signature checks with the issuer's keys (discovery, or a static `jwks`). Keys are cached; a failed refresh keeps the last ones.

- Scope `ingest`: bound to one `cluster`; a payload naming another cluster gets 403.
- Scope `gate`: `may_record` lets it record verdicts; without it, dry runs only.
- Scope `policy`: the policy repository's workflow (push mode, [supply-chain-policy.md](supply-chain-policy.md#push-mode-default)); `may_record` lets it push the policy; without it, proposals only.

Declare them in chart value `trustedIdentities`. The setup Job syncs them and the list is the whole truth: a removed entry is deleted. Identities made by hand before 0.7.0 are not deleted silently: the setup Job fails and names them until you list them (which keeps them) or run `manage.py sync_trusted_identities --prune` once. They are shown read-only, with who each one is (a ServiceAccount, or a repository, ref and workflow) and when its token was last accepted: Access → Service accounts (admins), a cluster's page (its importers), the Gates page (the CI callers).

```yaml
trustedIdentities:
  - name: prod-importer
    scope: ingest
    issuer: https://oidc.eks.<region>.amazonaws.com/id/<id>
    audience: kubeposture
    subject: system:serviceaccount:kubeposture-import:kubeposture-import
    cluster: prod
  - name: mirror
    scope: gate
    issuer: https://token.actions.githubusercontent.com
    audience: kubeposture-gate
    subject: repo:<org>/<repo>:environment:<env>
    claims: {repository: <org>/<repo>, ref: refs/heads/main}
    may_record: true
```

GitHub: a repository may send the immutable subject, `repo:<org>@<org id>/<repo>@<repo id>:<context>`; take the prefix from `gh api repos/<org>/<repo>/actions/oidc/customization/sub`.

An issuer whose keys are not published (a private API server): put them in the entry's `jwks`, from `kubectl get --raw /openid/v1/jwks`. Repeat after the cluster rotates its signing key.

The importer chart always uses a projected ServiceAccount token (`projectedToken`: audience `kubeposture`, 10 minutes), read for every request. Anyone who can create pods or ServiceAccount tokens in the importer's namespace can get such a token: guard that namespace's RBAC.

Local development has no issuer: `manage.py dev_ingest_token` (only with `DEBUG`) trusts a throwaway key and prints a one-hour token.

## Access

Who has which role comes from chart value `access`, by single sign-on email:

```yaml
access:
  defaultRole: viewer          # users the lists do not name; none = refused
  roles:
    admin: [alice@example.com]
    SecEngineer: [bob@example.com]
```

- A user has one role. It is applied at every login, and by the setup Job to users that already exist.
- A user left with no role is deactivated, which also ends open sessions. Listing them again does not reactivate the account: an admin does, in `/admin/`. A user deactivated there stays out whatever the lists say.
- The role is looked up by the email single sign-on gave at the first login; users cannot change their own email.
- Superusers (`adminUser`) are never changed: they are the break-glass accounts.
- Empty `access`: roles are not managed and a new user becomes a viewer.
- Access → Users shows the result, read-only.
