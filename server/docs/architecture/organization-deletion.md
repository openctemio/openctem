# Organization deletion with a grace period

An owner's request to delete an organization is not carried out at once. The
organization is closed to everyone immediately and deleted when the grace
period (14 days, `tenant.DeletionGrace`) ends; until then any owner can cancel
and everything works again as before. A platform administrator can delete an
organization at once from the console.

| | Owner request | Console "Delete now" |
|---|---|---|
| Route | `DELETE /api/v1/tenants/{tenant}` (owner, `team:delete`, recent sign-in) answers 202 with `deletion_due_at` | `POST /api/v1/admin/tenants/{tenantId}/purge` (super_admin, fresh authenticator code, reason, and a second super administrator's approval: 428 `SECOND_APPROVAL_REQUIRED` until given) |
| Effect | `tenants.status = 'pending_deletion'`, `deletion_due_at = now + 14 days`; refused to every credential at once (the organization access gate, see `organization-suspension.md`); live connections close | deleted at once, whatever its status |
| Audit | critical entry in the organization's log (`tenant.deletion_scheduled`); the deletion itself on the platform chain (`tenant.deleted`) | critical admin audit rows with the reason: `organization.purge_requested` before anything is deleted, `organization.purged` with the outcome, plus `tenant.deleted` |
| Undo | `POST /api/v1/auth/organization-deletion/cancel` by any active owner whose sign-in meets the organization's own rules (exceptions below) until the due time (`tenant.deletion_canceled`) | none |

The purge worker (`organization-delete`, every `WORKER_INVITATION_PURGE_INTERVAL`)
deletes the organizations whose grace ended through the same
`TenantService.DeleteTenant` the immediate deletion uses: stored files first,
then the rows (cascade), then a record on the platform audit chain. A failure
(storage down) leaves the organization pending and is retried on the next
run; one failure does not stop the others. Member accounts are kept; the
sessions the organization's own identity provider issued end with it, so those
people sign in again with their own account or through another organization.
An access token already issued to such a session still opens their other
organizations until it expires (`AUTH_ACCESS_TOKEN_DURATION`, 15 minutes by
default); it cannot be renewed.

## Flow

```mermaid
stateDiagram-v2
    [*] --> active
    active --> pending_deletion: DELETE /api/v1/tenants/{tenant} - owner, team delete, step-up, audit tenant.deletion_scheduled
    pending_deletion --> active: POST /api/v1/auth/organization-deletion/cancel - active owner, audit tenant.deletion_canceled
    pending_deletion --> purging: organization-delete worker claims the row (atomic UPDATE) when deletion_due_at passed (14 d)
    purging --> deleted: DeleteTenant; a claim older than 30 minutes is claimed again
    pending_deletion --> deleted: console purge - fresh code, reason, four-eyes, purge_requested audited first
    active --> deleted: console purge (any status)
    suspended --> deleted: console purge
    active --> suspended: console suspend
    suspended --> active: console unsuspend
    deleted --> [*]
```

`Schedule` updates only an `active` organization (a suspended one answers
409). While pending, the suspension gate refuses every credential; the
owner's sign-in lists the organization under `suspended_tenants` with
`deletion_due_at`. The worker purges at most 50 due organizations per run,
files first, and retries failures on the next run; accounts are kept.

## Cancelling

The worker claims an organization (`status = 'purging'`, one atomic UPDATE
guarded by `status = 'pending_deletion' AND deletion_due_at <= now`) before it
erases anything, and only a claimed organization is purged. A cancel updates
only a `pending_deletion` row whose due time is still ahead, so a cancel and
the purge cannot both win: a cancel after the due time, or once the row is
`purging`, answers 409 "The deletion has started and can no longer be
canceled." A `purging` organization is refused like a pending one.

A pending organization is refused to tenant tokens, so an owner cancels from
the sign-in page: the sign-in response lists the organization among the
suspended memberships with `organization_suspended: true` and
`deletion_due_at`, the web app offers "Cancel deletion" to owners, and the
cancel call authenticates with the session's refresh token (in the body, or
the cookie with the CSRF pair), like the first-team and onboarding steps.
The service re-checks that the caller is an active owner (effective role
`owner`, active membership, active account) in the database; anyone else
gets the same 403 whether or not the organization exists.

The offer follows every kind of sign-in, not only a password:

| Sign-in | Where the owner cancels |
|---|---|
| Password, authenticator code | A dialog on the sign-in page |
| Social account | `/auth/continue` leads to `/account/organizations`, or to the picker with several organizations |
| Organization's identity provider (OIDC, SAML) | The app finds the organization closed and goes on to `/auth/continue`, at most once a minute; then as above |

Both pages read `deletion_due_at` of `GET /users/me/tenants`. Only an owner with
an open membership gets that field; other members see the organization as
suspended and are told to ask one of its owners.

### The organization's sign-in rules

A cancel asks for the sign-in the organization itself asks for
(`AuthService.CheckEntryToStopDeletion`). While the organization is closed
nobody can change its settings or repair its identity provider, so a rule must
never keep every owner out until it is deleted:

| Rule | While the deletion waits |
|---|---|
| Two-factor required, not set up | Holds. Signing in with a password leads to the set-up first, also for a closed organization. |
| Verified e-mail required | Holds. The verification link does not need the organization. |
| The session comes from another organization's identity provider | Holds. The person signs in with their own account. |
| Single sign-on enforced, owner without a second factor | An owner who signed in within the last 10 minutes is enough. |
| Second factor confirmed by the identity provider; personal accounts blocked; two-factor on a session that cannot set one up | The same: a fresh sign-in is enough. |

An older session gets 403 `REAUTH_REQUIRED`. A rule that was passed over is
named in the audit entry (`sign_in_rules_not_met`). Losing an organization is
worse than reopening one: a reopened organization still asks for every rule
before anyone gets in.

## Threat model

- **A stolen owner session deletes the organization.** The request needs a
  recent sign-in (step-up), and the 14-day grace leaves the real owners time
  to notice (every member is refused from that moment) and cancel.
- **Data written during the grace.** None: the organization is refused to
  every credential (sessions, API keys, MCP, sensors, SCIM, CI, webhooks) and
  its scheduled work is skipped, exactly as for a suspension.
- **Cancel by a non-owner, or probing.** The cancel checks ownership before
  anything else and answers the same 403 for a missing organization; it is
  rate limited like token exchange.
- **The console deletes the wrong organization.** super_admin only, a fresh
  authenticator code (not the step-up window), a reason, a critical audit
  row; the platform's system organization is refused.
- **The audit row comes first.** A console purge cannot be undone, so the
  `organization.purge_requested` row is written before the first file or row
  goes. When it cannot be written (audit store down) the purge answers 503,
  nothing is deleted, the organization is not locked out and the second
  approval is handed back. The outcome row `organization.purged` follows the
  deletion; if only that write fails it is logged and the intent row remains.
- **A purge that fails half way.** Stored files are erased before the rows
  and the deletion is refused when they cannot be; the status cache is
  forgotten so the organization's real status applies again.

## Data

Migration `002915_organization_deletion_grace`: `tenants.status` gains
`pending_deletion`; `deletion_requested_at`, `deletion_requested_by` (users,
`ON DELETE SET NULL`) and `deletion_due_at`; a check keeps the due date and
the status together; a partial index serves the worker. The down migration
returns pending organizations to `active`.

### Tables without a foreign key to the organization

Rows of tables that do not reference `tenants` do not cascade. The tenant
delete (`TenantRepository.Delete`) erases them in the same transaction as the
`tenants` row; today that is `priority_class_audit_log`. The priority audit
retention controller also sweeps, in batches of 5,000, rows whose organization
no longer exists and rows whose class did not move (`previous_class =
new_class`, which the writers no longer store), then applies its 180-day
window in batches. A table added without a foreign key needs a step here.

## Tests

- `internal/app/orgdeletion/service_test.go`: owner-only schedule and cancel,
  conflicts, system organization, cache and sockets, purge continues past a
  failure, console purge (reason, failure audited and cache forgotten).
- `internal/app/orgdeletion/service_db_test.go`: against a migrated database,
  schedule refused at the gate at once, nothing deleted before the grace,
  cancel reopens, the worker deletes after the grace through the real tenant
  delete, member accounts kept.
- `internal/infra/http/handler/organization_deletion_cancel_db_test.go`: an
  owner can stop the deletion of a closed organization under each sign-in
  rule; an old session, a member and a missing second factor are refused.
- Web: the delete dialog's scheduled message, the sign-in cancel dialog, the
  offer on the account page and in the picker after a provider sign-in, the
  console badge, notice and "Delete now".
