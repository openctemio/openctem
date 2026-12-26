# Where a proxy pool leads

- Status: Building
- Design: [RFC-034](../rfcs/RFC-034-sensor-network-egress.md),
  [sensor-proxies.md](../architecture/sensor-proxies.md)

## Problem

A proxy pool either goes out to the internet or leads into the organization's
own network (a segment proxy). Only a person knows which. Today the platform
does not ask: a pool named for a sensor carries every target, and the default
pool carries public targets only. The person who sets up a pool should say it
once, and jobs should follow the answer.

## Requirements

- **R1.** A pool stores where it leads: `public` (out to the internet) or `all`
  (also into the organization's network), with who answered and when.
- **R2.** A pool nobody answered for carries public targets only. Internal
  targets of its sensors are scanned directly.
- **R3.** A sensor with a named pool uses that pool for internal targets only
  when the pool is `all`. The organization default pool carries public targets
  only, whatever the answer.
- **R4.** Pools that are named for a sensor when the update is installed keep
  carrying every target. They stay marked as not answered, so the console can
  ask.
- **R5.** The API returns the answer and whether a person gave it, and accepts
  it when a pool is created or changed. No other value than the two is accepted.
- **R6.** The answer is part of the audit entry. An answer that lets internal
  targets through the pool has severity high.
- **R7.** The platform records the network path of every scan, retest and
  validate job a sensor claims: direct, or which pool and which targets it
  carried. The record belongs to that claim and stays when the pool is deleted.
  A job without a record is "not known", never "direct".
- **R8.** The platform remembers that an organization has had a proxy pool, also
  after the pool is deleted.
- **R9.** A scan closes, or proposes to close, a finding on an internal target only
  when it reached that target the same way as the scan that last saw it: both
  directly, or both through the same pool. Public targets are not compared. A
  name is internal when one of its known addresses is, public when all are, and
  is compared when none is known.
- **R10.** A job without a recorded path counts as direct when the organization
  never had a proxy pool. When that closes a finding on an internal target, or
  proposes it, the timeline says so. In any other organization the path is not
  known and the finding stays open.
- **R11.** The console asks "Where does this proxy lead?" when a pool is created,
  when a sensor first uses a pool nobody answered for, and on the pool and the
  sensor page while sensors use such a pool. No answer is chosen beforehand.
  It may suggest "Out to the internet" for a proxy at a public address, and
  never suggests the other answer.
- **R12.** Before a sensor uses an unanswered pool, the console shows the proxy
  addresses, where they were seen to go out, and where the sensor goes out. What
  is not known is shown as not known.
- **R13.** The API refuses to name a pool nobody answered for to another sensor
  (`409 PROXY_POOL_REACH_UNANSWERED`). A sensor that already uses the pool keeps
  it, and sending that assignment again is accepted.
- **R14.** Adding a proxy at a public address, or one given by name, to a pool
  that carries every target needs the answer again in the same request
  (`409 PROXY_POOL_REACH_CONFIRM`). Nothing is saved without it. Removing,
  reordering or relabelling proxies, and adding one at an internal address, does not.
- **R15.** People who may change proxy pools get one notice for each pool that a
  sensor uses and nobody answered for. It is sent once, to active members of
  that organization, never to a service account.
- **R16.** A change to another field never sets back an answer given meanwhile.
  Of two answers at once the later one stands, both are in the audit log, and
  the revision of the pool never goes back.
- **R17.** An automatic retest that finds nothing on an internal target is
  inconclusive, with the reason, when its network path differs from the path of
  the scan that last saw the finding, or when either is not known.
- **R18.** A retest a person started keeps its result in that case, and its
  reason on the timeline begins with a sentence that the path differs or is not
  known, and that this does not prove a fix.
- **R19.** R17 and R18 compare as R9 and R10 do: public targets are not
  compared, and nothing changes in an organization that never had a proxy pool.
- **R21.** A change to a pool stores only the fields it sends, and the console
  sends only the fields the person changed.

## Acceptance scenarios

1. **New pool** (R1, R2, R5): Given a new pool without an answer, when it is
   read, then it says `public`, not confirmed.
2. **Answer** (R1, R5, R6): Given a pool, when an administrator sends
   `carries: all`, then the pool says `all`, confirmed, with the time, and the
   audit log has the change with severity high.
3. **Same answer** (R1): Given a pool that already carries everything but was
   never answered for, when the administrator confirms `all`, then it is
   confirmed and its revision does not change.
4. **Wrong value** (R5): Given a pool, when `carries` is anything else, then the
   answer is 400 and nothing changes.
5. **Another organization** (R5): When a person of another organization sends an
   answer, then they get 404 and nothing changes.
6. **Job of a named pool** (R3): Given a sensor with a named pool, when it
   claims a job, then the job says `public` before the answer `all`, and `all`
   after it.
7. **Default pool** (R3): Given a default pool answered `all`, when a sensor
   that inherits it claims a job, then the job still says `public`.
8. **Update** (R4, R8): Given one pool named for a sensor and one that is not,
   when the update runs, then the first carries `all` and the second `public`,
   and both are not confirmed.
9. **Direct job** (R7): Given an organization without a pool, when a sensor
   claims a job, then its path is recorded as direct.
10. **Claimed twice** (R7): Given a job claimed direct and handed back, when it
    is claimed through a pool, then the record is the second one. While the
    second claim has no record, the path is not known.
11. **Pool deleted** (R7, R8): Given a job that went through a pool, when the
    pool is deleted, then the job still says which path it took and the
    organization still counts as one that has had a pool.
12. **Organization deleted** (R8): Then its row goes with it.
13. **Another path** (R9): Given a finding on an internal address found directly,
    when a scan through a pool that leads into the network does not report it,
    then it stays open and its timeline says that the path was not covered.
14. **Same path, another sensor** (R9): Then the finding closes.
15. **Public address, another path** (R9): Then the finding closes.
16. **Old job, never a pool** (R10): Then the finding closes and its timeline says
    that the earlier path was taken as direct.
17. **Old job, once a pool** (R10): Then the finding stays open.
18. **First use** (R11, R12): Given a pool nobody answered for, when a person
    chooses it for a sensor, then nothing is chosen in the question, nothing is
    saved without an answer, and the answer is saved before the assignment. When
    only the assignment is refused, the dialog stays and says so, and a second
    press repeats only the assignment.
19. **Other change** (R11): Given an unanswered pool in use, when its name
    changes, then no answer is sent.
20. **Assign without an answer** (R13): Then 409, and the sensor keeps its path.
21. **Assignment sent again** (R13): Given a sensor that used the pool before the
    update, then it is accepted.
22. **New proxy outside** (R14): Given a pool that carries every target, when a
    proxy at a public address is added without the answer, then 409 and the list
    is unchanged; with the answer, both are saved.
23. **New proxy inside** (R14): Then no question.
24. **Notice** (R15): Given a used, unanswered pool, when the check runs twice,
    then each person who may change pools gets one notice, and nobody in another
    organization does.
25. **Two people** (R16): Given one person opened the pool before another
    answered, when the first saves a new name, then the answer stays. When both
    answer, then the later answer stands with a new revision.
26. **Automatic retest, another path** (R17): Given a finding on an internal
    address last seen directly, when an automatic retest through a pool that
    leads into the network finds nothing, then the result is inconclusive and the
    finding stays open.
27. **Person's retest, another path** (R18): Then the result is as before, and
    the timeline says that the path differs.
28. **Path not known** (R17, R18): Then the same, and the text says "not known".
29. **Never a pool** (R19): Then nothing changes, also without recorded paths.
30. **Still there** (R17): Given another path, when the retest finds the problem
    again, then the finding is still vulnerable.
32. **Switched off meanwhile** (R21): Given two people opened a pool, when one
    switches it off and the other renames it, then it has the new name and stays
    off.

## Permissions and isolation

- Who may do it: as for proxy pools today, with a recent sign-in confirmation
  for changes.
- Data scope: the organization of the session.
- Another organization: 404.
- What could be abused, and what stops it: a person who may edit pools could
  send internal targets through a proxy outside. The answer is explicit, needs
  the sign-in confirmation and is in the audit log with severity high. A sensor
  cannot set the answer or the recorded path: both come from the platform.
- Audit: `proxy_pool.created`, `proxy_pool.updated`.

## Data

- Migration `proxy_pool_carries`: three columns on `proxy_pools`, and the table
  `tenants_with_proxy_pools` (one row per organization), filled from the pools,
  the recorded job paths and the audit log. A trigger on `proxy_pools` writes
  the row, so no way to create a pool can skip it.
- Migration `command_network_path`: two nullable columns on `commands` without a
  default, so no table rewrite.
- Migration `proxy_pool_reach_notice`: one nullable column on `proxy_pools`, when
  the notice was sent.
- Existing data: pools named for a sensor get `carries = all`. Going back to the
  earlier version makes every named pool carry every target again.
- Size: at most 20 pools per organization. One update by primary key per claimed
  batch of jobs.

## Interface

`/api/v1/proxy-pools`: responses gain `carries`, `carries_confirmed` and
`carries_confirmed_at`; `POST`, `PATCH` and `PUT /{id}/endpoints` accept
`carries`. Two refusals: `409 PROXY_POOL_REACH_UNANSWERED` and
`409 PROXY_POOL_REACH_CONFIRM`.

## Out of scope

- Showing the recorded path of a job.

## Known limits

- A name that has a public address outside and an internal one inside, of which
  only the public one is known here, counts as public: its path is not compared,
  so a scan that took another path can close its finding.

## Open questions

| Question | Answer |
|---|---|
| May the default pool carry internal targets? | No |
| Is a pool named for a sensor before the update asked about? | Yes, and it keeps working until answered |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R5, R6 | `TestProxyPools_WhereAPoolLeads` |
| R3 | `TestProxyEgress_NamedPoolFollowsTheAnswer` |
| R4 | `TestProxyPoolCarriesMigration_DB` |
| R7 | `TestProxyEgress_JobRecordsItsNetworkPath` |
| R8 | `TestProxyPoolCarriesMigration_DB`, `TestTenantsWithProxyPools_DB` |
| R9, R10 | `TestCoverage_ClosesOnlyOnTheSameNetworkPath`, `TestInternalRoute`, `TestNetworkPath_AsksForAddressesOnlyWhereTheyDecide_DB` |
| R11, R12 | `web/src/features/proxy-pools/__tests__/pool-reach.test.tsx` |
| R13, R14 | `TestProxyPools_AnswerBeforeUse`, `TestNeedsReachConfirm` |
| R15 | `TestProxyPoolReachNotices_DB`, `TestNotifyUnanswered` |
| R16 | `TestProxyPools_AnswerSurvivesAnotherChange_DB`, `TestProxyPools_TwoPeopleAtOnce`, `TestProxyPools_RevisionNeverGoesBack_DB`, `TestProxyPools_ListCheckedAgainstAnotherAnswer_DB` |
| R17, R18, R19 | `TestRetestDB_AnotherNetworkPathProvesNoFix` |
| R21 | `TestProxyPools_ChangeStoresOnlyItsFields_DB`, `web/src/features/proxy-pools/__tests__/pool-reach.test.tsx` |
