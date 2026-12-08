# Exceptions: record, export, gates

Status: design, not implemented.

## Two states, two places

- **The record is KubePosture's database.** Exceptions are proposed, approved, renewed and revoked there. It holds drafts, who asked, who approved, the answers behind the decision and the history.
- **`exceptions.yaml` in a Git repo is the export, and it is what is in force.** Gates read only the file on `main`. An approved exception is "approved, not yet in force" until the export is merged.
- Nobody edits the file by hand. A hand edit is a divergence and is reported.

## File format

Our own, convertible to what a scanner needs. Not VEX: VEX states whether a product is affected, not what is allowed and until when.

```yaml
vulnerabilities:
  - id: CVE-2026-0001
    aliases: [GHSA-xxxx-xxxx-xxxx]
    purl: pkg:golang/google.golang.org/grpc   # without version
    images: [ghcr.io/example/app]             # globs; omitted = every image
    status: accepted                          # accepted | not_affected
    reason: "..."
    owner: team-a
    band: out_of_band
    requested_by: alice@example.com
    approved_by: [bob@example.com]
    expires: 2027-01-15
    mode: apply                               # apply | shadow
    priority: 50                              # 0-100; the highest matching entry wins
    ref: KP-1234                              # the KubePosture record
```

- `shadow`: the entry records which findings it would cover and changes nothing. A wide or new kind of exception can be checked before it suppresses anything. Gates ignore shadow entries.
- When an entry expires or is removed, its findings fall back to the next matching entry, or to the queue if none matches.

Converters generate scanner files from it. First one: Trivy's ignore YAML (with `expired_at`), generated per scanned image so the image scope holds.

## Export by pull request

1. The export job (on change, and hourly) renders the approved, unexpired list and compares it with the file on `main`.
2. If they differ it opens or updates **one rolling pull request**. The body lists what is added, changed and removed, with who and why.
3. Checks run; CODEOWNERS merge; merged means in force.
4. KubePosture reads `main` back and shows an exception as active only then.

**Read-back rules:**
- All or nothing: one invalid entry rejects the whole file, and the database is left as it was.
- A file with the same hash as the last good read is skipped.
- Limits on file size and entry count.
- The last failure is shown on the Sync screen and alerts.
- Every change an entry makes to a finding is an event with the entry's ref and the changed fields.

Credential: a GitHub App with contents and pull-request rights only. It cannot approve or merge.

The file lives in a small repo of its own. A GitHub App's write right covers a whole repo, so in a platform repo a hijacked KubePosture could push branches next to everything that deploys.

**Divergence alerts:** approved but not in force for more than a day; on `main` but unknown or revoked in KubePosture; the export job failing.

## Securing it

1. **Two keys.** KubePosture opens the pull request; only the repo's CODEOWNERS merge it; `main` is protected.
2. **In KubePosture:** exception events are append-only rows; the requester cannot approve; the approver's role is checked against the band; nothing is decided in Django admin; an agent never counts as a person.
3. **Verify check on the pull request** (rules kept in the exceptions repo): schema, expiry within the band's limit, requester and approvers named and different, a cap on new entries per pull request, the never-allowed list.
4. **People are told:** each merge is posted to chat, and each approver gets "you approved X".
5. **Never allowed:** a list no exception can override (known-malicious package, secret).

## Limits

Settings, per band: who approves and the longest duration. `not_affected` follows the same limits; a wrong one is the easy way around them. A fix planned inside the SLA is not a decision and needs no approval.

## Flow

1. A finding gets a band, a due date and an owner (namespace owner, else the cluster's default owner). Fixed in time: nothing else happens.
2. The owner or security proposes a decision for a unit: one (CVE, package), never one finding.
3. Approvers for that band approve in the UI.
4. The next export carries all newly approved exceptions in the rolling pull request.
5. 14 days before expiry it shows as expiring. Renewal is a new proposal, never automatic.
6. An exception is voided at once when its `void_if` fires: KEV listed, a fixed release appears, exposure changes, its evidence changes.
7. An exception that matches nothing deployed or mirrored any more is retired at the next export, but only when the new image was actually scanned. Without scan coverage the fix is "unverified" and the exception stays.
