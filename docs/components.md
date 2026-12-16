# Components and workload identity

## Components

One image, one Deployment per component; `KUBEPOSTURE_COMPONENT` picks the routes. Chart: `components.split: true`.

| Component | Routes | Service |
|---|---|---|
| `all` (default) | everything | `<fullname>` |
| `web` | UI, read API, admin, login | `<fullname>` |
| `ingest` | `/api/v1/imports/…`, `/api/v1/cluster-metadata/sync/` | `<fullname>-ingest` |
| `gate` | `/api/v1/gate/…` | `<fullname>-gate` |

Every component answers `/healthz` and `/readyz`. Expose each Service only to its audience: ingest to the clusters' importers, gate to CI, web to people.

- `monitoring.metricsPort`: `/metrics` only on that port (a second gunicorn listener), never on the app port. Business gauges come from `web` only. Without it, `ingest` and `gate` serve no `/metrics` at all (their app port is reachable from outside the cluster).
- `monitoring.serviceMonitor.metricRelabelings`: the gauges' `cluster` label is the workload's cluster; a scraper that stamps its own `cluster` overwrites it, so rename it here (e.g. to `kp_cluster`).
- `PASSWORD_LOGIN`: `on`, `loopback` (only on a port-forward to the pod: break-glass) or `off`. With SSO in front, use `loopback`.
- `podDisruptionBudget`, `zoneSpread`, `networkPolicy` (`from` per component, `metricsFrom`).

## Workload identity

Instead of a static ingest token, a caller sends an OIDC token its platform signs: a cluster's projected ServiceAccount token, or a CI job's token. KubePosture accepts it when an enabled `TrustedIdentity` of the right scope names its issuer, audience, subject (glob) and claims, and the signature checks with the issuer's keys (discovery, or a static `jwks`). Keys are cached; a failed refresh keeps the last ones.

- Scope `ingest`: bound to one `cluster`; a payload naming another cluster gets 403.
- Scope `gate`: `may_record` lets it record verdicts; without it, dry runs only.

Declare them in chart value `trustedIdentities` (synced by the setup Job; a removed entry is disabled):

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

Importer chart: `projectedToken.enabled: true` (audience `kubeposture`, 10 minutes); the token is read for every request. Once every importer uses it, set `INGEST_TOKENS_ENABLED=false`. Anyone who can create pods or ServiceAccount tokens in the importer's namespace can get such a token: guard that namespace's RBAC.
