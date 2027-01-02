# Suppression rules

A suppression rule is an organization's decision that a class of findings is a
false positive or an accepted risk: a tool rule id (exact, or a prefix ending
in `*`), optionally narrowed to a tool, a file path glob (`*`, `**`) and one
asset. It is requested by one person and approved by another, and it always
expires. Tables: `suppression_rules`, `finding_suppressions` (which rule
suppressed which finding), `suppression_rule_audit` (the rule's own trail).

Code: `pkg/domain/suppression` (entity, matcher `Rule.Matches` /
`Rule.MatchesCriteria`, service), `internal/infra/postgres/suppression_repository.go`
and `suppression_apply.go`, `internal/infra/http/handler/suppression_handler.go`,
routes in `registerSuppressionRoutes` (`internal/infra/http/routes/scanning.go`).

## Lifecycle

| Step | Who | What happens |
|---|---|---|
| Request | `findings:suppressions:write` | A pending rule with a required `reason_code` (the finding closure reason catalog of its type: a false-positive justification for `false_positive`, an accepted-risk reason for `accepted_risk` and `wont_fix`) and a required `description` (the note; at least 20 characters for the `security` and `dual` tiers). The approval policy gives it a `tier` and `approvals_required` (below). An asset-bound rule must name an asset the requester may see. The rule has an end (`expires_at`): 90 days when none is given, at most 365 days ahead; the end cannot be removed. Renewal is a new rule, reviewed and approved again. |
| Preview | `findings:suppressions:approve` | `GET /api/v1/suppressions/{id}/preview` returns `{matching_open_findings, capped, limit}`: the open findings an approval would close now. |
| Request | `findings:suppressions:write` | A pending rule. An asset-bound rule must name an asset the requester may see. The rule has an end (`expires_at`): 90 days when none is given, at most 365 days ahead; the end cannot be removed. Renewal is a new rule, reviewed and approved again. |
| Preview | `findings:suppressions:approve` | `GET /api/v1/suppressions/{id}/preview` returns `{matching_open_findings, capped, limit, in_scope_findings, sample}`: the open findings an approval would close now, how many of them are on assets the caller's data scope covers, and the first 10 of those (title, severity, asset, path; never evidence). The sample is empty unless the caller also holds `findings:read`, and a secret finding has no title in it (rule id and path only). |
| Approve | `findings:suppressions:approve` | Four-eyes: the approver is not the requester, unless the owner is the only eligible approver and sends `self_approval_reason` and a fresh `totp_code` from their authenticator app (audited Critical; a refused own approval is audited High as `suppression_rule.self_approval_refused`). The request names the `reviewed_updated_at` it approves; a rule edited since is refused (409). The approval closes the open findings the rule matches (below). |
| Reject | `findings:suppressions:approve` | The rule never applies. |
| Expire / delete | data-expiration controller / `findings:suppressions:delete` | The rule's suppressions are lifted (below). |

## A rule names what it covers

At least one criterion must narrow a rule: a rule id, a path or an asset. A pattern that fits every value (`*` as rule id;
`**`, `**/*` or `/**` as path) does not count, and neither does a tool alone. Creating a rule without one, changing a rule into
one and approving a pending one answer 400. `Rule.CoversEverything` decides it by asking the matcher itself. Rules stored
before this check keep working; the API returns `covers_everything: true` for them and the console marks them, so that somebody
replaces them ([spec](../specs/suppression-rule-criteria.md)).

## Approval policy

Rules follow the organization's approval policy (RFC-111,
`pkg/domain/suppression/policy.go`, `internal/app/finding/approval_rule_policy.go`):

- **Tier** from the worst open finding the rule matches now (at most
  `MaxFindingsAppliedOnApprove`): a false-positive rule is `peer` for standard
  findings and `security` for high and critical by default (floor `peer`; a
  rule decides future findings too, so it is `single` only under the levels below); an accepted-risk
  or won't-fix rule is `peer` / `security` / `dual` (floors `peer` /
  `security` / `security`). The organization's policy may raise any cell.
- **The levels** (research note 549 OD-6): a rule follows the organization's
  false-positive level (false-positive rules) or risk acceptance level
  (accepted-risk and won't-fix rules), judged on the worst match. Where the
  level lets the requester decide alone (they hold
  `findings:suppressions:approve`, the rule was made by a person, they own no
  matched asset), the rule is stamped `single` (0 approvals) and approved at
  once by its requester at creation (`Service.approveAlone`: the policy is
  judged again under the rule's lock, the sign-off and the approval are one
  transaction, the rule's audit and the organization's audit log record it
  with `decided_alone`). An
  organization cell above the platform default still applies.
  A rule that is already waiting is never decided alone: when its requester's
  own approval failed at creation, or the level was relaxed afterwards, one
  other eligible person approves it (`Result.ForWaiting`).
- **Who approves:** members with `findings:suppressions:approve` (owners and
  admins included), never the requester or a person who changed what the
  waiting rule matches (its rule id, tool or path; both except the lone-owner
  path above) and never an owner of the asset of a matched finding or of the rule's asset.
  The security pool and its fallback work as for finding requests.
- **Sign-offs:** each approval is a row in `approval_signoffs`
  (`subject_type = suppression_rule`); the last required one approves the rule
  and closes its findings in the same transaction (rule row locked). A partial
  approval answers 200 with the rule still `pending` and
  `approvals_collected` / `approvals_required`, recorded as `signed` in the
  rule's trail and `suppression_rule.signed` in the audit log. An edit of the
  rule voids earlier sign-offs (only sign-offs made after the rule's
  `updated_at` count; older ones are removed at the next sign-off).
- `security` and `dual` approvals need the approver's recent
  re-authentication (403 `STEP_UP_REQUIRED`). Refusals answer 403
  `APPROVER_NOT_ELIGIBLE` with `details.reason` or 409 `NO_ELIGIBLE_APPROVER`
  and are audited `suppression_rule.approval_refused`.
- An accepted-risk or won't-fix rule's end must be within the acceptance cap
  of the worst finding it matches at approval (the approval is refused
  otherwise; edit the end).
- CI inline-ignore requests are created with `reason_code = risk_accepted`.

The audit log also has `suppression_rule.created` (who requested the rule and
what it matches) and, when the levels let the requester put it in force without
another person, at creation or by an edit, `suppression_rule.approved` with
`decided_alone` (High). A request made by a pipeline is recorded in the rule's own trail only.

### A rule in force follows the levels of today

The tier a rule was approved under says how many people stand behind it
(`Rule.ApprovedTier`; a rule from before tiers were stored counts as `peer`
when another person approved it, else `single`). A rule closes a **new**
finding only when that tier is at least the one the finding needs now under the
organization's policy and levels (`approvalpolicy.RuleNeeds`,
`Rule.EnoughFor`). When several rules match, the first with enough approvals
decides. So after an organization raises a level, or when a more serious
finding appears than the rule was approved for:

- the rule keeps what it closed and closes no new finding it is short for;
- the CI gate counts such a finding too, and its reason says that an exception
  matches but a second approval is missing (`exception_short`; the one line of
  a library says for how many of its vulnerabilities), without naming the
  exception: the verdict reaches pipeline logs. The run's page in the console
  names it for a reader with `findings:suppressions:read`. On the line of a
  library the name shows only when the exception matches the worst finding of
  that line;
- `GET /api/v1/suppressions/{id}` returns `needs_tier` and
  `waiting_findings` (open findings in the reader's data scope it is short
  for), the list returns `below_level` for a rule under what the level asks of
  every rule, and `GET /api/v1/findings/{id}` returns `approval_short`;
- the same approve call adds the missing approval. An earlier approver counts
  only while they are active, still hold the permission and changed nothing the
  rule matches, and never twice. The policy is judged again under the rule's
  lock, so two approvals at once cannot both be the last. The last one closes
  the waiting findings in the same transaction and the audit log carries their
  number and `raised_from`. A stop before the end leaves no approval and no
  closed finding, so approving again is safe.

What a new finding needs is judged on its severity, priority, exploitation
signals and asset, so ingest classifies a batch before it applies the rules
(`FindingProcessor.classifyAndDecide`). Anything that could not be read counts
as the most serious. A finding a rule closes announces no priority change, gets
no due date and sends no created event. When the levels cannot be read the
import stops before it writes, and the CI gate counts every finding a rule
matches. With both levels off nothing here applies, apart from a stricter cell
the organization set.

## Every rule ends

A rule hides findings from the backlog and the CI gate, so a rule that never
ends hides them for good. The domain gives every rule an end
(`suppression.RuleEnd`: default `DefaultRuleDuration` = 90 days, at most
`MaxRuleDuration` = 365 days), the database refuses a row without one
(`chk_suppression_rules_expires_at_set`, with a 90-day column default for
writers that name none, such as CI inline-ignore requests), and the expiry job
lifts the rule's suppressions when it passes. A finding such a rule makes
`accepted` takes the rule's end; the database gives any accepted finding
written without an end the default length
([finding-status-lifecycle.md](finding-status-lifecycle.md#risk-acceptance-end)).

Rules made before the end was required were given 90 days from the upgrade by
migration `suppression_rule_end_backfill`; the pending and approved ones carry
a review flag (`review_flagged_at`, `review_reason = no_end_date`), shown as a
"Review" badge in the list and a callout in the rule's detail, so an approver
looks at them again. An edit of a pending rule clears the flag; for an approved
rule (which cannot be edited) an approver clears it with
`POST /api/v1/suppressions/{id}/reviewed` (`findings:suppressions:approve`,
409 when not flagged): the rule keeps its end, the rule's trail records the
cleared flag and the tenant audit log has `suppression_rule.reviewed` with the
flag before and after.

## Where an active rule applies

- **Approval (existing findings).** In the approval's transaction the rule row
  is locked and re-checked (still pending, still the reviewed version), then
  every open finding of the organization the rule matches gets the rule's
  disposition: `false_positive` for a false-positive rule, `accepted` for an
  accepted-risk or won't-fix rule, with resolution `suppressed`. Each changed
  finding gets a `finding_suppressions` link (`applied_by = approval`) and a
  `status_changed` activity naming the approver and the rule; the rule's
  `approved` audit entry and the tenant audit log carry the count
  (`applied_findings`, `capped`). The response returns the same count.
- **Ingest (new findings).** A new finding a rule matches lands with the
  rule's disposition before it is stored (`internal/app/ingest/processor_suppression.go`);
  the suppressions module toggle is honored.
- **CI gate.** The gate excludes a finding an active rule covers at evaluation
  time, so a rule approved after a finding was first seen counts at once.
- **Sensors.** Sensors read the active rules of their organization, without the
  tiers: a gate a sensor evaluates on its own honors every active rule.

### Which findings an approval changes

- Open work only: `vulnerability.SuppressionApplyFromStatuses(disposition)`,
  the active statuses the platform may move to that disposition. A
  false-positive rule closes `new`, `confirmed`, `in_progress` and
  `fix_applied`; an accepted-risk rule closes `new` and `confirmed` and leaves
  work in progress alone (someone decided to fix it).
- Never: findings already `false_positive`, `accepted`, `duplicate`,
  or `resolved`; findings a person reported (sources
  `pentest`, `manual`, `bug_bounty`, `red_team`, `audit`, `incident`); other organizations'
  findings; findings of other assets when the rule is asset-bound; findings
  without a file path when the rule has a path condition.
- Matching is the rule's own matcher. SQL narrows the candidates (tenant, open
  status, source, tool, rule id or LIKE-escaped prefix, asset, path present)
  page by page in id order; Go applies `Rule.MatchesCriteria`, globs included.
  The preview runs the same code, so its number is what the approval changes
  (barring findings that change in between).
- Bounded: one approval changes at most 10 000 findings
  (`suppression.MaxFindingsAppliedOnApprove`). Beyond that the preview and the
  response say `capped`; the remaining findings stay open, and the CI gate and
  ingest still honor the rule for them, where it has enough approvals.
- The update re-checks tenant, status and source under a row lock, so a
  finding someone moved after it was read is skipped.

## Lifting

When a rule is deleted or expires, every finding linked to it that is still in
the suppression's disposition (resolution `suppressed`, status `false_positive`
or `accepted`) is re-linked to another active rule that matches it, or reopened
as `new` with a `reopened` activity (`liftSuppressionsInTx`). This reverses
what the approval and ingest applied, whichever of the two linked the finding.
A finding someone has moved since is left alone.

A delete does not remove the rule. It sets the rule's status to `deleted` with
`deleted_at` and `deleted_by` (the actor) and keeps every criterion, in the
same transaction that lifts the findings and writes the rule's `deleted` audit
row (actor, rule id, name, status), so a rule is never deleted without it.
A deleted rule never matches a finding (matching, the active list, the CI gate
and the sensors' list all read approved rules only), cannot be edited,
approved, rejected or deleted again (409), and is hidden from the default list.
`GET /suppressions?status=deleted` lists deleted rules, and
`GET /suppressions/{id}` still returns one, read only. Its `finding_suppressions`
rows stay as the record of what it hid. The tenant audit log also gets
`suppression_rule.deleted`.

## What the audit log records

Every step of a rule is one entry in the organization's audit log, on the
resource `suppression_rule`:

| Step | Action | Carries |
|---|---|---|
| Created by a person | `suppression_rule.created` | the rule's fields |
| Edited while pending | `suppression_rule.updated` | the changed fields, before and after |
| Approved | `suppression_rule.approved`, `.signed`, `.self_approved` | findings changed; `decided_alone` when approved at creation |
| Rejected | `suppression_rule.rejected` | the requester; the reason is on the rule |
| Review flag cleared | `suppression_rule.reviewed` | the flag, before and after |
| Reached its end | `suppression_rule.expired` | the end; the actor is `system` |
| Deleted | `suppression_rule.deleted` | who |

Requests a repository's own files make in CI are one entry per run
(`ci_run.exceptions_requested`), not one per rule. The rule's own trail
(`suppression_rule_audit`) is written in the transaction of each step; the audit
log entry follows it, and a failed write is logged as a warning (the step stays).
The note and the rejection reason are free text and are never copied to the audit
log. In names, rule ids, tools and patterns, secrets in a known format are masked
there; any other text is copied as it is.

## Security

- Tenant: every query carries the rule's `tenant_id`; the rule is loaded by
  tenant and id, so another organization's rule is 404 for both the preview and
  the approval. Tests: `suppression_apply_db_test.go` (cross-tenant negative).
- Data scope: approval acts organization-wide, so `matching_open_findings` is
  organization-wide too. It is a number, never a finding, and only people who
  may approve see it (`authorization-matrix.md`). The sample and
  `in_scope_findings` are limited to the caller's data scope (the same
  `FilterForCaller` as every by-id read): a finding on an asset the caller
  cannot see is counted in the organization total and never listed. Without a
  scope filter wired the sample is empty (fail closed). Tests:
  `suppression_preview_sample_db_test.go` (scope and cross-tenant negatives).
- Separation of duties: the requester cannot approve their own rule while
  someone else can; a lone owner approves their own rule only with a reason
  and a fresh authenticator code, never as a side effect of a plain approve,
  and not within 7 days of any member being suspended, offboarded or removed; the approval pins the reviewed version, so a rule widened
  after review cannot be approved by mistake.
- Abuse: a broad rule (for example rule id `*`) closes at most
  the cap per approval, and every change is attributable (activity per finding,
  rule audit entry, tenant audit log) and reversible (delete the rule).
