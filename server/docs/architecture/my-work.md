# My Work

My Work (`/my-work` in the console) is the personal start page: what waits on
the signed-in person, their team, and their requests. Every queue is a view on
the caller's own rows, read through the same caller-scoped endpoints as the
rest of the console, so a count always equals the total of the list it opens.

## Queues

| Queue | Rows | Source |
| --- | --- | --- |
| Assigned to me | open findings assigned to me, to one of my groups, or on an asset I own | quick view `my_queue` (`related_to=me`) |
| My team | open findings assigned to anyone who shares an active group with me, or to that group | quick view `my_team` (`related_to=my_team`) |
| Due soon (chip) | my open findings whose SLA deadline is within 72 hours, overdue included; one reported fixed waits for a check and is not counted | quick view `my_due_soon` |
| Awaiting my review | pending finding status requests I may still decide | `GET /api/v1/approvals?queue=review` |
| Requested by me | the finding status requests I made | `GET /api/v1/approvals?queue=requested` |
| Acceptances expiring | accepted risks of mine that end within 30 days | quick view `my_accepted_expiring` |
| My tasks | open remediation tasks assigned to me or to one of my groups | the remediation task list with `assignee=me` |
| Checklist rows | one per checklist with items assigned to me that have no result, where I may record one | `GET /api/v1/me/inbox/checklists` |

The quick views (`GET /api/v1/findings/quick-views`) carry each view's
`params`, the `GET /findings` query string that lists it; the count and the
list compile the same params in the same caller scope. My work asks for its own
views only (`views=`). On a very large organization a count can run out of its
time: the views then come with their `params` and no `count`, the tabs show no
number and the list is read as usual.

## Checklist rows

A checklist item of a pentest campaign can be assigned to a person.
`GET /api/v1/me/inbox/checklists` answers one row per checklist with such items
left (`campaign_id`, `campaign_name`, `checklist_id`, `checklist_name`,
`items_left`, at most 100 rows, `total` the number of all).

A row is listed when all of these hold:

- the item is assigned to the caller and its result is `untested`;
- the campaign is not `completed`, `canceled` or `archived` (a campaign on hold
  still takes results);
- the caller is on the campaign's team now (`pentest_campaign_access`, so
  directly or through a group) with a role that may record a result: lead or
  tester (`pentest.ChecklistRecorderRoles`, the same list the items route and
  the assignee check use). An organization administrator who is not on the
  team gets no row;
- the caller holds `pentest:campaigns:read` and `pentest:findings:write` and
  the pentest module is on.

The row opens the campaign's Checklist tab on that checklist, filtered to the
caller's untested items
(`?view=checklist&checklist=<id>&assignee=mine&result=untested`), so the figure
on the row is the number of items listed there. A campaign with such items in
several checklists has one row for each.

The read is one statement. The planner starts from the person's campaigns, or,
when they are on many, from their own items
(`idx_pentest_campaign_checklist_items_assignee` on `tenant_id, assignee_id`,
items with an assignee only).

## Approval queues

`GET /api/v1/approvals?queue=review|requested` keeps the list's tenant, data
scope and pentest visibility, and adds:

- **review**: pending requests the caller may still decide. The caller holds
  `findings:approve`, did not make the request, has not signed it yet, and
  does not own the finding's asset (the approval policy never lets an owner
  decide), did not give an AI agent that work and, under a policy that says
  so, is not the finding's assignee. A request of a group exception is decided with its group and is
  left out, and so is one past its decide-by time. Without `findings:approve`
  the queue is empty.
- **requested**: the caller's own requests (filter with `status`).
- `queue_counts`: the pending count of both queues, in the same scope.
- `to_decide` (on `queue=review`): the review queue plus the group exceptions
  the caller may decide, one each. It is the number on the Approvals menu
  entry. The sole member of an organization also counts their own requests,
  which they may approve themselves.
- On each row, `finding` (severity, priority class, KEV, EPSS, asset name now)
  and, for a pending request, `changed_since_request`: the approval policy's
  class reasons that hold now and did not at request time (`kev`,
  `severity_critical`, `exploit_validated`, ...), compared with the
  evaluation the request stored. The approver sees that a finding became known
  exploited after the requester asked.

A queue needs a signed-in person: an API key or a platform caller gets 400.

## Inbox summary

`GET /api/v1/me/inbox/summary` counts every queue of the signed-in person in
one call, for the sidebar's Inbox count and the tab counts:

```json
{
  "queues": {
    "assigned": 5, "team": 9, "due_soon": 2, "review": 3,
    "requested": 2, "expiring": 1, "tasks": 1, "ready_to_close": 1,
    "to_review": 0, "checklists": 1
  },
  "total": 15
}
```

- **Same predicates as the lists.** The endpoint compiles no filter of its
  own. The finding queues are counted by the quick-view code
  (`CountQuickViewsOf`, the views `my_queue`, `my_team`, `my_due_soon`,
  `my_accepted_expiring`, `to_review`, one statement); review and requested by the
  approval queue counter (`CountApprovalQueues`, the `queue_counts` of
  `GET /approvals?queue=`, one statement); tasks by the remediation task
  list's own count (`CountTasks`, `assignee=me` over the open states `open`,
  `in_progress`, `verifying`, `on_hold`); ready to close by the closure
  proposal count (`GET /findings/closure/proposals`); checklists by the
  `total` of `GET /me/inbox/checklists` (checklists, not items). Each runs as the caller,
  so a count equals the total of the list it opens; `inbox_summary_db_test.go`
  checks that per queue for an owner and a scoped member.
- **Total** = assigned + review + requested + expiring + tasks +
  ready_to_close + to_review + checklists, over the queues present. A finding that is both
  assigned to me and waits for my check is in both queues and counts once. My team is other people's work and
  Due soon is part of Assigned to me, so neither is in it.
- **Queues follow permissions.** A queue the caller cannot use is absent from
  `queues` (its tab is left out), never 0:

  | Queue | Needs |
  | --- | --- |
  | assigned, team, due_soon, expiring, requested | `findings:read` |
  | review | `findings:read` and `findings:approve` |
  | ready_to_close, to_review | `findings:read` and `findings:verify` |
  | tasks | `findings:remediation:read` and the remediation module |
  | checklists | `pentest:campaigns:read`, `pentest:findings:write` and the pentest module |

  Without `findings:approve` the review condition is the list's empty one
  (it matches nothing) and the key is absent. Ready to close needs the permission that
  decides a proposal, as the sidebar badge does.
- **Caller.** Tenant, user and permissions come from the session; the route
  takes no parameter. An organization API key or a platform caller (no
  person) gets 400. A delegated credential of a person reads on that
  person's own scope rows, as every list does.
- **Cost.** At most five count statements plus the scope lookup, the same
  number whatever the data size (`TestReadQueryBudget` holds the route to its
  entry in `testdata/read_budget.json`). The route runs under the heavy-read
  limiter like the quick views; a finding count past its 5 s limit leaves
  the finding queues (`assigned`, `team`, `due_soon`, `expiring`) and `total`
  out and names them in `not_counted`; the other queues are counted as usual,
  and `my_work` says they were not counted in time. The response is `Cache-Control: no-store`: the count changes after
  each decision and a shared browser must never show one person's counts to
  the next.

Key files: `internal/app/inbox/service.go`,
`internal/infra/http/handler/inbox_handler.go`,
`internal/infra/http/routes/inbox.go`.

## Security

- Checklist rows: tenant and user come from the session and every table in the
  statement is filtered by that organization. A person removed from a campaign
  reads nothing of it, its name included. No free text of an item is returned.
- The queue filters only narrow the caller's existing approval list; they
  never widen it. Deciding still goes through `POST /approvals/{id}/approve`
  (findings:approve, step-up, the approval policy re-evaluated now, four-eyes)
  and `/reject`.
- `related_to=me` and `related_to=my_team` bind the acting user; a user-less
  key and a system caller are refused. My team adds no visibility: a
  teammate's finding outside the caller's data scope stays hidden, an ended
  group membership and an inactive group do not count, and a group of another
  tenant reaches nothing.

## Console

`web/src/features/my-work/` (page `app/(dashboard)/my-work`):

- One tab per queue with its count; a tab the caller cannot use is left out
  (Awaiting my review without `findings:approve`, My tasks without
  remediation read). The tab is in the URL (`?tab=`); `?due=72h` turns on the
  Due soon chip of Assigned to me.
- The list is shown whenever the list itself answered; the only error a finding
  queue shows is its list's own. If the views cannot be read at all, the queue
  asks with its own built-in params (without the informational filter, so it
  never hides work).
- Assigned to me shows the checklist rows above its findings (not while the
  Due soon chip is on: items have no due date). With no row nothing is drawn.
  The rows and the findings are drawn together, so the table does not move.
  With rows and no finding, the list says so in one line; the full empty state
  is for when there is neither.
- The Assigned to me count is its findings plus its checklist rows (rows, not
  items), the same rows the inbox summary's total counts. While either figure
  is unknown the tab shows no number.
- Finding queues list the quick view's own `params` (nearest SLA first on
  Assigned to me); View all opens the same list on Findings; Triage these and
  the header's Triage button open triage mode on the view (Triage needs
  `findings:status`).
- The SLA cell is the shared `SlaDueChip` (also on Findings): the status, the
  time left or past due (hours under two days), and a marker when the policy's
  KEV cap set the deadline.
- Awaiting my review decides in place through the shared approval decision
  dialogs (`useApprovalDecision`, also on the approvals inbox): Approve asks
  for a recent sign-in, Reject asks for a reason. Keys while a row has focus:
  `j`/`k` move, Enter opens the finding, `a` approves, `r` rejects.
- Requested by me can remind the approvers or withdraw a request.
- An empty queue names one next step (findings due in 72 hours, triage, your
  own findings) and a secondary link.
- The header links to "Assets I own" with a count: the asset list with the
  Mine view on (`owned_by=me`, [spec](../specs/assets-i-own.md)). The count is
  the total of the list's own read with one row per page, so the two agree.
  Its read starts only after the page's own content (the counts and the open
  queue's rows) has arrived; it is left out at 0, on a failed read and without
  `assets:read` (no read is made then).
- A hard load sends at most seven API requests (the session bootstrap, the
  support-access banner, the quick views, one approval queue page, the task
  count, the owned asset count, the open tab's rows), and one more for the
  checklist rows and their count when the person may record checklist
  results (the page reads no other inbox route, and the inbox summary would run
  every count again). The
  budget is in `web/e2e/request-budget.json`.
