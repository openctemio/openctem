# What a Test campaign's page lets people do

- Status: Building
- Design: docs/architecture/campaigns.md, docs/architecture/pentest-campaign-completion.md

## Problem

When the campaign's quick-view panel became a page, some of what it held was not
carried over. On the page nobody can give a completion sign-off, the lead cannot
cancel the campaign or change its name or client, and three notices are gone. The
Findings tab shows at most 100 findings and does not say so. The API does all of
this already. It is solved when each of these works on the page again, for the
same people as before.

## Requirements

- **R1.** The Report tab shows the completion sign-off: how many are needed, from
  whom, who signed. Who may sign gets Sign off, who signed gets Withdraw, and who
  may change the policy gets Change policy.
- **R2.** Whoever may change the phase can cancel a campaign that is being planned
  or tested, from the More menu, after a confirmation that names the campaign.
- **R3.** Whoever may edit the campaign can change its name and its client in one
  dialog from the More menu, while the campaign is open. Every other field keeps
  its value.
- **R4.** The header says the reader's role on the campaign ("Admin access" for an
  administrator who is not on the team), and "No new findings" once the campaign
  is delivered, canceled or closed.
- **R5.** An open campaign after its end date says so above the stages, with the
  date. The end date itself is not late. A delivered, closed or canceled campaign
  is never late. The list, the page and the Timeline card use one rule. The
  date is a calendar day and reads the same in every time zone.
- **R6.** The list says "Not shown to you" only to a campaign client, whose
  progress is held back. A Test campaign without findings says "No findings yet".
- **R7.** The Findings tab reaches every finding. Search and filters run over the
  whole campaign, not over the first 100 rows, and the table gives the full count.
  The reader keeps the choice of 25, 50 or 100 rows a page. A page never passes
  for the whole list, and a selection ends when the filter or the page changes.

## Acceptance scenarios

1. **A reviewer signs** (R1)
   - Given a campaign in reporting that needs a reviewer's sign-off
   - When the reviewer opens Report, chooses Sign off and confirms
   - Then one sign-off is sent for that campaign, without naming a person.
2. **No sign-off for a role outside the policy** (R1)
   - Given the same campaign, and a tester or a client the policy does not list
   - When they open Report
   - Then they read the state and get no Sign off; the API refuses them (403).
3. **Nobody signs for someone else** (R1)
   - Given a client who may sign, sending another member's id with the sign-off
   - Then no sign-off is recorded for that member.
4. **The lead cancels** (R2)
   - Given a campaign being planned or tested
   - When the lead chooses Cancel campaign and confirms
   - Then the status changes to canceled. Keep campaign changes nothing.
5. **Others cannot cancel** (R2)
   - Given a tester, a reviewer, an observer, a client, or an administrator who is
     not on the team
   - Then the menu has no Cancel campaign, and the API refuses the change (403).
6. **Rename** (R3)
   - Given the lead of an open campaign
   - When they save a new name and client
   - Then both are stored and the scope, dates and rules are unchanged. With an
     empty name, Save says what is missing and sends nothing. A tester and a client are not offered it.
7. **Role and state in the header** (R4)
   - Given each role, and a canceled campaign
   - Then the header reads "Your role: Tester" and "No new findings".
8. **Past the end date** (R5)
   - Given a campaign whose end date was two days ago, is today, or was last month
     on a canceled or delivered campaign
   - Then only the first one says "Past the end date".
   - And a reader west of UTC sees the same day as everyone else.
9. **Progress in the list** (R6)
   - Given a campaign without findings, read by its lead and by its client
   - Then the lead reads "No findings yet" and the client "Not shown to you".
10. **More than 100 findings** (R7)
    - Given a campaign with 250 findings
    - When the reader goes to the second page, filters by severity or status, or
      searches
    - Then the request carries the page or the filter, and the table gives the
      full count. A new filter starts at the first page.
    - And the table opens at 25 rows and offers 50 and 100.
    - When the list shrinks to 100 or fewer while a later page is open, then the
      table still gives the real count. A page that no longer exists gives way to
      the last one that does.
    - When findings are selected and the filter changes, then nothing is selected.

## Permissions and isolation

- Who may do it: unchanged. Cancel is a phase change: the lead, or an
  administrator who is on the team. Editing is the lead or an administrator.
  Signing is a member whose role the campaign's policy lists.
- Data scope: unchanged; the team only, and a client sees published findings only.
- Another organization: 404, unchanged.
- What could be abused: signing for another person. The API takes the person from
  the session, never from the request.
- Audit: unchanged; status change, edit, sign-off and withdrawal are recorded.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: the Findings tab reads one page of 100 at a time, filtered in the database.

## Out of scope

- The order and look of the page.

## Test plan

| Requirement | Test |
|---|---|
| R1 to R5 | `web/src/features/pentest/components/__tests__/test-campaign-page-actions.test.tsx` |
| R1, R2 (refusals) | `internal/infra/http/handler`: TestPentestCampaignCompletion_DB, TestPentestCampaignCancel_DB |
| R6 | `web/src/features/campaigns/components/__tests__/campaign-list.test.tsx` |
| R7 | `web/src/features/pentest/components/__tests__/pentest-findings-section-paging.test.tsx` |
