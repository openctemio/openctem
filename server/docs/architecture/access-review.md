# Access review

A periodic check of who has access to an organization. It lists members and
API keys with what they can do and how much they see, and the reviewer keeps
them row by row. **It never changes anyone's access**: there is no "remove"
here, and a row nobody answers keeps what it had and is listed as not checked.
Removing access stays with the pages that already do it.

## Who

Owner or administrator, and in addition `team:members:read` (read) or
`team:members:write` (start, keep, finish). API keys are refused. Nobody
decides their own row.

## API

All under `/api/v1/organization/access-review`; the organization is the
session's.

| Method | Path | What |
|--------|------|------|
| GET | `/current?group=to_check\|unchanged&cursor=` | the open review, one page of 50; also the last finished one |
| POST | `/` | start; 409 while one is open |
| POST | `/current/decisions` | keep up to 100 rows |
| POST | `/current/finish` | freeze the result |
| GET | `/{id}/export.csv` | a finished result; recent sign-in (step-up), rate limited, audited |

## Rows and flags

A row is a member or an API key, with a snapshot of its access. Its flags say
why it should be looked at: new or more access since the last finished review,
administrator, a custom role with sensitive permissions, a team with elevated
rights, a direct asset grant, not seen for a long time, outside account. The
first review has nothing to compare with, so it marks nothing as new.

`access_version` is a hash of the snapshot. A keep names the version the
reviewer saw; when the access changed in between, the row stays undecided
(`changed`). A flagged row is not kept as part of a batch
(`needs_single_check`). A row of another organization is `not_found`.

## "Sees"

`accessSees` (`internal/infra/postgres/access_sees.go`) counts, for many
accounts at once, the assets the asset read rule lets each one read: full data
access sees everything; anyone else their `user_accessible_assets` rows
without deleted and out-of-scope assets and without hidden private program
assets. An account with none shows the findings assigned to it instead.

Private program assets hidden from the reader are not counted. A stored copy
(kept or finished rows) counts none of them, so a frozen result reveals
nothing to a later reader.

`ACCESS_SEES_SCALE=1` runs the measurement: 500 members, 100,000 assets,
under 300 ms for a page.

## The finished result

Finishing settles every undecided row (`not_checked`, `changed` or `removed`),
stores a hash of the decisions, and writes it to the audit log. Names and
addresses are not part of the hash: erasing an offboarded person's data blanks
them in stored reviews and the hash still matches.

## Audit

`access_review.started`, `.decided`, `.finished`, `.exported`.
