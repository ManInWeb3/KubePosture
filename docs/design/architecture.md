# Security platform around KubePosture

Status: design, not implemented. Today KubePosture ingests, enriches and prioritises; everything about exceptions below is planned.

## The idea

One definition of "good enough to deploy" (rules plus recorded decisions), written once and enforced in three places: when something enters (mirror, pull request), when it starts (admission), while it runs (KubePosture).

Without it each place grows its own rules and its own allowlist, and they disagree.

## Diagram

```mermaid
flowchart LR
  T[Third-party charts and images] --> M[Mirror gate: scan, quarantine]
  A[Own code, Dockerfiles, IaC] --> P[PR check: image and config scan]
  M --> R[(Registry)]
  P --> R
  R --> AD[Admission: image sources, Pod Security]
  AD --> C[Clusters]
  C --> TO[trivy-operator, Kyverno reports, inventory]
  TO --> KP[KubePosture: enrich, context, band]
  F[Feeds: EPSS, KEV, OSV] --> KP
  KP --> UI[UI: queue, exceptions, coverage]
  UI --> DB[(Exceptions in KubePosture DB: the record)]
  DB -- export job: one rolling PR --> SY[Exceptions repo: checks, CODEOWNERS review]
  SY -- merge --> EX[exceptions.yaml on main: in force]
  EX --> M
  EX --> P
  EX -- read back --> KP
  KP -- MCP: tools and prompts --> AG[Agent, any runtime: assess, draft]
  AG -- answers and proposals --> KP
  UI -. audit line on stdout .-> LG[Log store]
  KP --> AL[Metrics and alerts]
```

## Stages

| Stage | Question it answers | Reads the exceptions file |
|---|---|---|
| Mirror gate | May this third-party version come in? | Yes |
| PR check | May this change merge? | Yes |
| Admission | May this pod start? | No (image sources and Pod Security only) |
| Runtime scan | What runs, and what is wrong with it? | No |
| KubePosture | What matters, by when, and what did we accept? | It writes it |

## Rules of the design

- KubePosture's database is the record of every exception. The file in Git is an export, and it is what is in force. See [exceptions.md](exceptions.md).
- KubePosture can propose; it cannot put anything in force alone. The pull request in the exceptions repo is the second gate.
- An agent reads and proposes. It never approves. See [mcp.md](mcp.md).
- A verdict (fix, exempt until a date, not affected) is computed by code from facts and answers. See [exception-decision.md](exception-decision.md).
- One KubePosture instance per estate; no data crosses.
- Every decision event is also one JSON line on stdout (logger `kubeposture.audit`), for a log shipper to collect.

Build order: [roadmap.md](roadmap.md).
