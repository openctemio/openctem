# Scan approval governance

Design: [RFC-073](../rfcs/RFC-073-scan-approval-governance.md).

An organization chooses how much human approval its scans need: **Off**
(default), **On** (its approval rules decide) or **Strict** (the rules
decide with two approvers and a justification, and scope entries keep
their approvals). A platform administrator can set the least mode; a stricter
choice of the organization's owner always applies.

## Where things live

| Piece | Code |
|---|---|
| Modes, platform policy, rules, presets, evaluation | `pkg/domain/scangov` |
| Organization settings section `scan_governance` | `pkg/domain/tenant/scan_governance.go`, `internal/app/tenant/scan_governance.go` |
| Settings service (mode, rules) | `internal/app/scangov` |
| Platform policy and the mode in force | `internal/app/scanpolicy` (`EffectiveMode`, `ScanGovernanceMode`) |
| Routes | `GET/PUT /api/v1/organization/settings/scan-governance[/mode|/rules]`, `POST .../scan-governance/test` (rule tester, `internal/app/scangov/tester.go`), `GET/PUT /api/v1/admin/settings/scan-approval-policy`, `GET/PUT /api/v1/admin/tenants/{id}/scan-approval-policy` |
| Scope entries | `internal/app/scope/entries.go` (`loadPolicy`: approvals only in Strict) |
| Requests and run gate | `pkg/domain/scangov/request.go`, `definition.go`; `internal/app/scangov/requests.go`, `gate.go`; `internal/app/scan/governance.go` (definition, facts, gate call in `triggerLoadedScan`); `internal/infra/postgres/scan_approval_repository.go` |
| Signer floors | `SIGNER_LEDGER_MIN_APPROVALS`, `SIGNER_LEDGER_T2_MIN_APPROVALS` (`internal/signer/ledger.go`) |
| Tier ceilings (Strict only) | `scangov.TierCeilingsEnforced`; dispatch gate `internal/app/easm/active_gate.go` (`SetTierPolicy`); ledger `set_tier_ceilings` (`internal/app/scope/ledger.go` `CommitTierCeilings`, `internal/signer/ledger.go`) |

## Mode in force

```
platform override (tenants.scan_approval_policy)  ─┐
platform default (platform_settings)               ├─> policy ─┐
                                                               ├─> scangov.Effective -> off | on | strict
owner's choice (tenants.settings.scan_governance.mode) ───────┘
```

The mode in force is the stricter of the owner's choice and the least mode of
the policy: `tenant_controlled` has none, `on` raises Off to On, `strict`
leaves Strict only. The policy never lowers what the owner chose. Any read
error: scope entries count as Strict, a run is refused.

### Organizations the platform used to keep off

The policy once had a value `off` that kept approval off over the owner's
choice. A stored `off`, and `off` sent by an older client, now read as
`tenant_controlled`; stored rows are not rewritten.

Applying the owners' choices at the upgrade would have stopped scans without
warning, so the migration holds each organization whose owner had chosen On or
Strict under `off`: `tenants.scan_approval_held_until`, 14 days ahead.

```
upgrade ── held until day 14: mode Off (or the least mode, if one is set)
  day 0   every owner told in the app and by e-mail
  day 11  told again
  day 14  the owner's choice applies; written to the organization's audit log
  any day the owner saves a mode ──> it applies at once and the hold ends
```

`internal/app/scanpolicy/hold.go` compares the time on every read, so the end
does not depend on the hourly `scan-approval-hold` controller, which sends the
notices, records the end and brings the signer's tier ceilings in line. Each
owner and each way (app, e-mail) is recorded on its own
(`tenants.scan_approval_hold_told`): one that fails does not stop the others,
and the next run sends only what failed. A hold that cannot be read is an
error (fail closed). Nothing in the product starts or extends a hold.
`choice_applies_at` in both settings responses gives the date.

Signed tier ceilings: until the controller has run after the end of a hold (at most an hour),
the signer's copy still allows what Off allowed; the server already refuses
under Strict.

## Rules

Conditions read the definition (intensity, tools, targets, schedule,
placement, zone), the inventory (tags, criticality, crown jewels) and the
caller: requester role and group, origin (`ui`, `api_key`,
`service_account`, `mcp`, `ci`, `system`, set by the authentication
middleware with `scangov.WithOrigin`), trusted service accounts, and
business hours in the organization's timezone
(`internal/app/scangov/requester.go`, directory
`ScanApprovalRepository.RequesterProfile`). Unknown caller or time is
caught (fail closed).

The criticality condition (`min_criticality`) reads each target asset's
**effective** criticality: the highest of its own criticality, its business
units (a unit inherits its parents'), the business services it powers and
the assets it is a control plane for. It is the same resolver finding
priority uses (`BusinessContextLookupRepo.EffectiveCriticalities`), so an
asset raised by its unit or service cannot escape a rule on high-criticality
assets. Deleted assets are not targets. A lookup error fails the evaluation
(the run is not started).

The number of targets counts every direct target, and every asset reached
through a group, a wildcard or a rule once, also when more than one of them
reaches it. A wildcard itself counts as one.
The inventory conditions read the asset a direct target names, looked up in its
normalized form, and the asset of its host; the host is not counted again. A URL
also reads the service it is on, and a host the URLs stored on it. An address
range reads the address assets inside it and the network asset of that name, in
one query on the address index; it counts as before. Above 10,000 address assets
the criticality of the range is taken as critical.
Known gap, planned: a network asset that a group or a rule reaches gives its own
facts, not those of the addresses inside it.
The targets are read once per run that asks for approval, and by the form's
preview. With approvals Off they are not read at all.

A scan that chooses its targets by tag or filter
([asset-selection.md](asset-selection.md)) is approved with that rule and the
owner it is resolved as: changing either needs a new approval, another set of
matches does not. The conditions (tags, criticality, number of targets) read
the same resolved list the run sends. Scans without a rule keep the
definition they were approved with.

Conditions inside a rule are AND'ed, rules are OR'ed. Every matched rule
is listed; the matched rule with the most approvals decides the approvers;
evidence requirements add up; the shortest validity wins; Strict raises
approvals to two and asks a justification. Monitor rules never block.

## Scope entries and the signer

In Off and On a scope widening takes effect without a second person (any
caller with `attack_surface:scope:write`, with step-up; no member requests),
a new exclusion is in effect at once (its creator recorded as `approved_by`)
and taking one out of effect needs no second person (in every mode a later
end keeps an exclusion in effect: it only adds protection, so it is audited
with both windows and the exclusion approvers are told instead of a new
review; in Strict a shorter window, deactivation or deletion needs another
exclusion approver with step-up, `Exclusion.AuthorizeReduction`); a scope entry is not a
tier ceiling (its targets may get any probe the scan's
intensity and rules allow); the change still goes to the signer ledger
(labelled `scan_approval:<mode>`, `policy_required_approvals: 0`, with
`set_tier_ceilings: false`). In Strict the RFC-054 §7 approvals and the
entries' `max_tier` apply and the signer checks both. Operators who want
recorded approvals for every organization set the signer floors and make
Strict the least mode.

Rows left pending from a time an organization was in Strict are put into
effect by the `scope-pending-settle` controller once its mode is Off or On
(`scope.Service.ActivateLeftoverPending`, hourly): each row goes through
`commitEntry` / `commitExclusion`, so the signer accepts the widening before
the database holds it, and each is audited with actor `system`. Strict
organizations keep theirs.

The ledger holds each organization's tier ceilings (on or off) so it is
never wider than the database and never refuses what the database allows:

```
owner / platform mode change crossing Strict
   leaving Strict ── signer accepts set_tier_ceilings:false ──> save mode   (refused: mode stays Strict)
   entering Strict ── save mode ──> set_tier_ceilings:true (best effort; sync narrows otherwise)
every scope widening ── carries set_tier_ceilings as the database has it
sync ── may turn ceilings on, never off (off in the snapshot only counts as diverged)
```

## Requests and the run gate

```
New Scan ── POST /scans/approval-preview ──> rules ──> "needs approval by ..."
save scan ── POST /scans/{id}/approval ──> request (digest of the definition)
approvers ── POST /scan-approvals/{id}/approve ──> approved (run now if asked)
every run ── triggerLoadedScan ── CheckRun: Off | not required | approved(digest, valid, enough approvals) ──> run
                                         else SCAN_APPROVAL_PENDING / SCAN_APPROVAL_REQUIRED (blocked run)
```

### Flow

Checked against the code of v0.19.1 and develop on 2026-11-05. There is no
run status that waits for an approval: a refused trigger, manual or
scheduled, is recorded as a `blocked` run with the refusal code (coverage
pauses the capability instead, `coverage_readiness.go`).

```mermaid
sequenceDiagram
  autonumber
  actor R as Requester (scans:write)
  actor A as Approver (scans:approve, step-up)
  participant API as API: scangov.Service
  participant DB as Postgres: scan approval requests
  participant T as scan.Service: triggerLoadedScan
  R->>API: POST /scans/{id}/approval (definition digest)
  API->>DB: supersede an older pending request, insert pending
  API-->>A: notify eligible approvers who see every target (none: the owners)
  alt approver is the requester
    A->>API: approve
    API-->>A: refused (never one's own request)
  else approver cannot see every target
    A->>API: approve
    API-->>A: 403 SCAN_APPROVAL_TARGETS_HIDDEN (they may reject)
  else eligible approver
    A->>API: POST /scan-approvals/{id}/approve
    API->>DB: record the approval, approved when enough
  else owner and no one else can approve
    R->>API: POST /scan-approvals/{id}/self-approve with a fresh TOTP code
    API->>DB: approved, audited high, admins notified
  else reject
    A->>API: POST /scan-approvals/{id}/reject
    API->>DB: rejected, requester notified
  end
  opt approved with run on approval
    API->>T: RunApproved: the full trigger path, every gate again
    Note over API,T: A failure here is only logged.
  end
  T->>API: CheckRun on every later trigger
  alt approval matches the digest, valid, enough approvals
    API-->>T: allowed (a run-only approval is consumed atomically)
  else none
    API-->>T: SCAN_APPROVAL_REQUIRED or SCAN_APPROVAL_PENDING
    T->>DB: blocked run with that refusal_code
  end
```

- Every request read is tenant-scoped (`repo.Get(tenant)` plus an equality
  check, `internal/app/scangov/requests.go`); eligibility is
  `ScanApprovalRequest.EligibleFor` (`pkg/domain/scangov/request.go`).
- An approver sees every target of the request at the moment of approval
  (`internal/app/scangov/sight.go`, `scan.Service.CallerSeesTargets`): the
  targets as written, the members of its asset groups, and what its rule
  matches for the person it runs as. Otherwise the answer is 403
  `SCAN_APPROVAL_TARGETS_HIDDEN` and the request carries `approve_blocked:
  targets_hidden`; rejecting stays open. The approvers a request lists and
  counts, and the ones that keep an owner from approving alone, are those who
  see every target. The notice goes to them; when there is none, the owners
  are told to change the rule or give an approver access. A lookup that fails
  refuses the approval.
- Scan commands: `POST /commands` with type `scan` is not a run of a saved
  scan, so no approval covers it. While the mode in force is On or Strict it
  is refused with 409 `SCAN_APPROVAL_REQUIRED` and audited as denied
  (`GovernsRuns`, `internal/app/scangov/gate.go`; `refuseGovernedCommand`,
  `internal/app/scan/command_gate.go`); a mode that cannot be read refuses
  it too. Off keeps scan commands as they are (owners and administrators,
  the target checks of a trigger). A scan is run from Scans, submitted for
  approval, or as an emergency run.
- The facts of a workflow scan come from its workflow's steps, read only
  when the workflow is the organization's own or a shared system template
  (`governanceWorkflowSteps`, `internal/app/scan/governance.go`). The
  preview takes the workflow id from the request: an unknown id and another
  organization's private workflow both count as a workflow without steps,
  so the two answers are identical.
- Emergency run: `POST /scans/{id}/emergency-run` (`scans:approve` +
  `scans:execute` + step-up), owner or administrator, 1 to 24 hours, audited
  critical, then `RunApproved`.
- Approved scope entries reach the signer ledger the same way (see
  [job signing](job-signing.md#scope-reaches-the-ledger)).

A change to a field of the definition changes the digest: the next run
needs a new approval, and the request shows the diff from the last approved
definition. A run-only approval is consumed when the run starts.
