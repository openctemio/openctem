# One address for every campaign

- Status: Building
- Design: docs/architecture/campaigns.md

## Problem

A campaign opens at `/pentest/campaigns/<id>` or `/remediation/campaigns/<id>`
depending on its kind, so a link, a notification or an exported report must know
the kind first, and the menu and breadcrumb say "Pentest" for work that is not
all pentest. One address for both kinds removes the guess. It is solved when every
link to a campaign uses `/campaigns/<id>` and every old link still opens it.

## Requirements

- **R1.** A campaign of either kind opens at `/campaigns/<id>`.
- **R2.** Each old address redirects there (308) and keeps its tab and query:
  `/pentest/campaigns/<id>`, `/remediation/campaigns/<id>`,
  `/pentest/findings?campaign=<id>`, `/pentest/reports?campaign=<id>` and
  `/pentest/campaigns?id=<id>`. Links already sent keep working.
- **R3.** New links use `/campaigns/<id>` everywhere: web links, links the server
  builds, notifications and exports.
- **R4.** `GET /api/v1/campaigns/{id}` answers the kind, id and name of a campaign
  the caller may read. An unknown id, another organization's id, a campaign the
  caller is not on, a kind the caller may not read and a kind whose module is
  disabled all answer the same 404, with the same body.
- **R5.** The breadcrumb and the menu say Campaigns for both kinds.
- **R6.** API paths do not change.

## Acceptance scenarios

1. **Readable ids** (R1, R4)
   - Given a Test campaign the caller is on and a Fix campaign in the caller's scope
   - When each id is asked
   - Then the answers are `test` and `fix` with the name.
2. **Every refusal is one 404** (R4)
   - Given an unknown id, another organization's id, a campaign the caller is not on,
     a malformed id, a missing permission and a disabled module
   - When each is asked
   - Then status and body are identical, and name no reason.
3. **Old addresses** (R2)
   - Given each old address, with a tab or other query
   - When it is opened
   - Then it redirects to `/campaigns/<id>` with the same tab and query.
4. **New links** (R3)
   - Given a link built by the web or the server
   - Then it is `/campaigns/<id>`; a guard test fails on any source that builds an old page address.
5. **Not found page** (R1, R4)
   - Given a 404 from the kind read
   - When the page opens
   - Then it offers the way back to Campaigns and says nothing about why.

## Permissions and isolation

- Who may do it: a caller with either kind's read permission (403 for every id
  otherwise, so it says nothing about one id); what they get depends on the kind: Test needs `pentest:campaigns:read`, the pentest module and
  membership of the team (administrators read all); Fix needs
  `findings:remediation:read`, the remediation module and the caller's data scope.
- Data scope: each kind's own rule, the same as its detail read.
- Another organization: the same 404 as an unknown id.
- What could be abused: probing ids to learn that a campaign exists, or which
  module is on. The one answer for every refusal and the lack of a web route gate
  on `/campaigns/<id>` stop that.
- Audit: none (a read).

## Data

- Migration: none.
- Existing data: unchanged.
- Size: one primary-key read per kind asked.

## Interface

`/campaigns/<id>` (page), `GET /api/v1/campaigns/{id}`. Wording: Campaigns, en and
vi. No setting.

## Out of scope

- The shared page shell and tabs of both kinds (docs/specs/campaign-detail-page.md).

## Open questions

| Question | Answer |
|---|---|
| Does a disabled module give a different answer? | No: the same 404 (coordinator, 2026-12-22). |

## Tests

| Requirement | Test |
|---|---|
| R1, R4 | `internal/infra/http/handler`: TestResolveCampaign_AnswersTheKindOfAReadableId |
| R4 | `internal/infra/http/handler`: TestResolveCampaign_EveryRefusalIsTheSame404 |
| R2 | `web/src/config/__tests__/legacy-routes.test.ts` |
| R3 | `internal/app/compliance`: TestPentestNotificationLinksPointAtUIPages; `widgets` quality drill test; `web/src/features/campaigns/lib/__tests__/campaign-address.test.ts` |
| R1, R4 | `web/src/features/campaigns/components/__tests__/campaign-router.test.tsx` |
| R5 | no web gate and breadcrumb: `web/src/config/__tests__/validation-nav.test.ts` |
| R6 | the API route tests are unchanged |
