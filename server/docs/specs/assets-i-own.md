# Assets I own

- Status: Agreed
- Design: none (a starter view of the asset list and one list filter)

## Problem

A person named as the owner of assets cannot list those assets. The asset list
filters by owner only by picking people from a list, and it shows every kind of
owner, including people who are only kept informed. `GET /api/v1/me/assets`
does not help either. It returns ids only, of every asset in the person's data
scope (groups, grants and ownership), with no names, no counts and no
filters, and no screen reads it. It is solved when a person opens the asset
list on a "Mine" view and sees the assets they own, with the list's usual
columns, filters and phone layout.

## Requirements

- **R1.** The asset list API takes `owned_by=me`. It keeps the assets on which
  the signed-in person is a `primary` or `secondary` owner by name. These are
  the same two kinds that give data scope. A group the person belongs to does
  not count, and neither do the `stakeholder`, `informed` and `regulatory` kinds.
- **R2.** `owned_by` is a filter of the list's query engine: it works in the
  URL, in query text (`owned_by = me`), in saved views and in the stats and
  count reads of the list, and it adds to the caller's data scope, never
  widens it.
- **R3.** `owned_by` takes the one value `me`, resolved from the authenticated
  person, never from the request. Any other value is a 400 with the field
  named. A request with no person (an API key with no user) is refused as the
  findings list refuses `related_to=me` without one (400).
- **R4.** The asset list's Views menu has a starter view "Mine" (vi "Của tôi").
  It turns `owned_by=me` on and off, and its check mark follows the filter
  wherever the filter was set. It adds no menu entry, page or tab.
- **R5.** With "Mine" on and nothing owned, the list's empty state says how a
  person becomes an owner: "You own no assets yet. An administrator names
  owners on an asset's page, or by rules on a group." (vi "Bạn chưa sở hữu tài
  sản nào. Quản trị viên chỉ định chủ sở hữu trên trang của tài sản, hoặc bằng
  quy tắc của nhóm."). It offers "Show all assets", which turns "Mine" off.
- **R6.** The person's work page links to the view as "Assets I own" with the
  count (vi "Tài sản tôi sở hữu"). The link shows only to a person with
  `assets:read`, and only when the count is above zero. The count is the
  total of `GET /api/v1/assets?owned_by=me&per_page=1`. The link is one small
  outline button in the page header, not a tab and not a queue.
- **R7.** The view uses the list's own columns, including the open findings
  count and the out-of-scope label, its phone cards and its other filters.
  Assets the default list leaves out (not ours, retired, archived) stay left
  out unless the person widens the list as usual.
- **R9.** A saved view, a shared view or a shared link that holds
  `owned_by=me` always means the person who opens it, never the person who made
  it. Nothing about the maker is stored for it.
- **R10.** The count on the work page and the total of the list come from the
  same read (the asset list's total with `owned_by=me`), so they cannot differ.
  The link loads after the work page is shown and never holds it up. When the
  read fails, the link is left out and no error is shown.
- **R11.** A person without `assets:read` gets no link and no error on the work
  page, and the work page makes no asset read for them.
- **R8.** `GET /api/v1/me/assets` is unchanged. Its description says that it
  lists the person's data scope, not the assets they own.

## Acceptance scenarios

1. **Owner opens Mine** (R1, R4, R7)
   - Given A is the primary owner of asset X, the secondary owner of Y, and
     informed on Z, and A's group owns W
   - When A turns on "Mine"
   - Then the list shows X and Y only, with their open findings counts, and
     the URL holds `owned_by=me`
2. **Scope still applies** (R2)
   - Given A owns X and Y, and A's data scope no longer holds Y (a group was
     removed, and an owner from a rule left with it)
   - When A lists `owned_by=me`
   - Then only the assets in A's scope are listed. The count and the stats
     agree with the rows.
3. **No one else's ownership** (R3)
   - When A asks for `owned_by=<B's user id>`
   - Then the answer is 400 naming `owned_by`, and nothing of B's is shown
4. **Another organization** (R1, R3)
   - Given A owns assets in organizations O1 and O2
   - When A, signed in to O1, lists `owned_by=me`
   - Then only O1's assets are listed
5. **No person** (R3)
   - When an API key with no user lists `owned_by=me`
   - Then the answer is 400, as for `related_to=me` on the findings list
6. **Nothing owned** (R5)
   - Given A owns nothing
   - When A turns on "Mine"
   - Then the empty state says how a person becomes an owner, and "Show all
     assets" turns "Mine" off
7. **Work page link** (R6)
   - Given A owns 3 assets and has `assets:read`
   - Then A's work page shows "Assets I own 3", which opens the asset list
     with "Mine" on. With 0 assets, or without `assets:read`, there is no link.
8. **Query text and saved view** (R2)
   - When A types `owned_by = me` in query mode, or saves a view with "Mine" on
     and B opens it
   - Then the list shows the asset owner's own assets each time: B sees B's.

9. **Shared link means the opener** (R9)
   - Given A copies the asset list link with "Mine" on and sends it to B
   - When B opens it
   - Then B sees B's own assets, or the empty state of R5 if B owns none. No
     asset of A's is shown.
10. **Ownership removed** (R1)
    - Given A was the primary owner of X, and an administrator removes A as owner
    - When A next opens "Mine"
    - Then X is not listed and the work page count drops by one
11. **Private program** (R2)
    - Given A is the primary owner of X, and X belongs only to a private
      program A is not a member of
    - When A lists `owned_by=me`
    - Then X is not listed and not counted
12. **Same person, other organization, counts** (R1, R10)
    - Given A owns 2 assets in O1 and 5 in O2
    - When A, signed in to O1, opens the work page
    - Then the link says 2, and the list opened from it has a total of 2
13. **Read fails** (R10)
    - Given the asset read for the count fails
    - When A opens the work page
    - Then the page shows as usual, with no link and no error
14. **No `assets:read`** (R11)
    - Given A owns assets but has no `assets:read`
    - When A opens the work page
    - Then there is no link and no error, and no asset read is made

## Permissions and isolation

- Who may do it: `assets:read`, as for the rest of the asset list. There is no
  new permission.
- Data scope: the filter joins the list's existing scope condition. A person
  sees only the owned assets that are in their scope.
- Another organization: the filter's subquery is pinned to the caller's tenant
  (assets and tenant members). Another organization's ownership never matches.
- What could be abused, and what stops it: someone might try to list another
  person's assets through the filter. `owned_by` takes only `me`, and the
  person comes from the token. Someone might also try to see assets outside
  their scope, but the scope condition still applies.
- Audit: none. It is a read, like the rest of the list.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: the subquery uses `idx_asset_owners_user (user_id, asset_id)`.
  Measure `EXPLAIN (ANALYZE, BUFFERS)` on a synthetic dataset (several
  tenants, 1 million assets, one person owning 5,000) before the server PR
  lands. Put the numbers in its body.

## Interface

- Asset list: a starter view "Mine" in the Views menu, beside "Unowned". The
  empty state is as in R5.
- Work page: a link line "Assets I own" with the count.
- API: `GET /api/v1/assets?owned_by=me`, and the same field in the stats and
  count reads and in query text.

## Out of scope

- Assets owned through a group the person belongs to ("My team's"). It could
  be a second value later.
- A page, menu entry or tab of its own.
- Changing `GET /api/v1/me/assets`, other than its description.
- Owner confirmation ("this asset is not mine"), which already has its own view.

## Open questions

| Question | Answer |
|---|---|
| Do a group's assets count as "mine"? | Proposed: no (R1). Group ownership is a team's, and data scope already covers it. |
| Does the view show the out-of-scope assets a person owns? | Proposed: as the default list does (R7). "Do not scan" stays visible with its label; not ours, retired and archived stay hidden. |
| A starter view or a stored saved view? | Proposed: starter view (R4). It needs no rows per person, and it reads the same for everyone. |

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | `pkg/domain/assetlist/owned_by_test.go` (only `me`, a user id refused, no person refused); `internal/infra/postgres/asset_owned_by_db_test.go` (owners of every kind, two tenants, a removed owner, a private program) |
| R2 | `internal/infra/postgres/asset_owned_by_db_test.go` (total equals rows); `pkg/querylang/owned_by_test.go` |
| R4 | `web/src/features/assets/lib/__tests__/inventory-owned-by.test.ts` ("Mine" preset, `owned_by` in the URL and the API params) |
| R5 | `web/src/features/assets/components/inventory/__tests__/inventory-mine-empty.test.tsx` |
| R6 | `web/src/features/my-work/__tests__/owned-assets-link.test.tsx`; `my-work-page.test.tsx` (link in the header, not a tab) |
| R9 | `inventory-owned-by.test.ts` (the preset stores only `owned_by=me`); `asset_owned_by_db_test.go` (two people read the same filter) |
| R10, R11 | `owned-assets-link.test.tsx`: the same read as the list, none at 0, loading or failure, no read without `assets:read` |
| R7 | e2e asset list with "Mine" at 1440 and 390 px |
| R8 | none: a description change, checked in review |
