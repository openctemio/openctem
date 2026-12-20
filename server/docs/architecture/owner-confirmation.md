# Owner confirmation

Owners go stale: people change teams and leave, and the asset keeps their name.
Owner confirmation asks the owners of the assets that matter most, now and then,
whether they still own them. It is on by default, never blocks anything and
never removes an owner.

## Status

| Part | State |
|---|---|
| Stored questions (`asset_owner_confirmations`), the daily job, the in-app notice to the user owners, the organization policy | **Shipped** |
| Answers ("Yes, mine", "Not mine"), the `owner_confirmation` list filter, the Needs attention reason `owner_not_confirmed` **Shipped** |
| Notices to group owners, e-mail and chat notices | Planned (v1 tells user owners in the app only) |

## Which assets are asked about

One predicate, `assetlist.OwnerConfirmationEligibleSQL`, used by the job:

- not deleted, status `active` or `stale`;
- at least one owner of the asset's own organization: a user who is a member of
  it, or a group of it (a user or group of another organization never counts,
  the same tenant-pinned test as the `owner` health field);
- and either a crown jewel, or `exposure = public` with criticality `critical`
  or `high`.

## The job

The `owner-confirmation` controller (module `assets`) ticks hourly. The store
lets one organization run **at most once in 24 hours** (`asset_owner_confirmation_runs`,
claimed with a conditional upsert, so replicas never double up). For an
organization whose policy is on, one transaction:

1. records the run;
2. deletes the `due` rows of assets that are no longer eligible (nothing to
   ask); `confirmed` and `disputed` rows of such assets stay as history;
3. makes `due` (with `requested_at = now()`) up to 5000 eligible assets that
   have no row, or whose `confirmed` answer is older than the interval. A
   `disputed` row stays until someone answers it; a `due` row is left as is.
   A big organization is therefore spread over days;
4. marks the reminders: a question still `due` 14 days after it was asked and
   never reminded gets `reminded_at` set, once.

Every statement filters on `tenant_id`. The job never changes an asset or its
owners.

### Notices

After the transaction commits, each user owner (a user in `asset_owners` who is
an active member of the organization) gets one in-app notification of type
`owner_confirmation`: "3 assets wait for you to confirm you own them", linking
to `/assets/attention/owner-not-confirmed`. A reminder is one more notice
("Reminder: ...") for the assets reminded in that run. The body lists asset
names only, at most 10, then "and N more". **Findings, severities and any other
asset data never appear in a notice.** The notice goes through the notification
service, so each person's own preferences (in-app off, muted type, minimum
severity) apply. Group owners are not notified in v1. A failed notice is logged
and does not undo the question; the reminder after 14 days is the retry.

Metric: `openctem_owner_confirmation_assets_total{kind="asked|reminded"}`.

## Organization policy

Settings section `owner_confirmation`, `GET` and `PUT`
`/api/v1/tenants/{tenant}/settings/owner-confirmation` (owner or administrator
with `settings:read` / `settings:write`, the same gate as asset lifecycle).
The tenant is the caller's own organization.

| Field | Meaning |
|---|---|
| `disabled` | `true` turns the question off. Absent or `false` means on. |
| `interval_days` | How long a confirmation lasts. `0` or absent means 180; allowed 30 to 730. |

A change is audited (`tenant.owner_confirmation_updated`, with the before and
after values). A disabled organization is never visited by the job; rows already
stored stay.

The settings page is Settings > Asset lifecycle, section "Owner confirmation".

## Answers

`POST /api/v1/assets/{id}/owner-confirmation` with `{"answer": "mine" | "not_mine", "note": "..."}`
(the note is optional, at most 500 characters), and
`POST /api/v1/assets/owner-confirmation/bulk` with `{"asset_ids": [...], "answer": ..., "note": ...}`
for at most 200 assets, which answers `{"answered": n, "skipped": n}`.

- Route gate: `assets:read`. The caller must see the asset (data scope: out of
  scope answers 404, never 403) and be a listed owner (a user owner, or a member
  of an owner group) or hold `assets:write`; anyone else gets 403. In a bulk
  answer the assets the caller may not answer for are counted as skipped.
- An asset that is not asked about and has no stored question answers 409
  `OWNER_NOTHING_TO_CONFIRM`.
- `mine`: the question is confirmed, with the time, the person and the note, and
  the owners are asked again after the interval.
- `not_mine`: the question becomes disputed. Owners are not changed. The other
  user owners and the organization's administrators get one in-app notice
  ("<person> says <asset> is not theirs", names only, never the note), except the
  person who answered. An administrator changes the owners with the usual
  ownership actions; a new `mine` answer clears the dispute.
- Every answer is audited as `asset.owner_confirmed` or `asset.owner_disputed`,
  with the previous state and whether a note was given (the note text stays in
  the question, not in the audit entry).

## The queue

`GET /assets?owner_confirmation=due|disputed|open` lists the assets with a
stored question (`open` is due or disputed), inside the caller's data scope.
Needs attention shows them as the reason `owner_not_confirmed`
(`owner_confirmation=open&attribution=approved`), whose bulk bar offers "Yes,
mine" and "Not mine" to every reader.

## Security notes

- The organization comes from the authenticated principal. Every query on the
  new tables, including the job's, filters on `tenant_id`; the foreign key
  `(tenant_id, asset_id)` to `assets` keeps a row from pointing at another
  organization's asset.
- Notices name assets only. They carry no finding, severity, address or note.
- The question never removes or changes an owner: nothing here writes
  `asset_owners`, including a "not mine" answer.
- Who answers is checked in the same transaction that writes the answer, with the
  organization from the principal; a user or group of another organization never
  counts as an owner.
- The feature never blocks a scan, an import, a finding or an asset edit.
