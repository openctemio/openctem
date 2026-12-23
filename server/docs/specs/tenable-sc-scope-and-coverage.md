# Tenable.sc scope and coverage

- Status: Agreed
- Design: [Tenable.sc connector](../architecture/tenable-sc-connector.md), [RFC-047](../rfcs/RFC-047-tenable-sc-sensor-connector.md)

## Problem

An organization that scans with Tenable.sc cannot see in OpenCTEM what
Tenable.sc is set to scan, which assets it never reaches, or why a finding is
still open. With license rotation, Tenable.sc forgets hosts, so OpenCTEM has to
be the memory. Solved when a person can answer, for any asset: is it covered,
when was it last checked, and why is this finding still open.

"Rotation off" means Tenable.sc has enough licenses and runs its own schedules.
"Rotation on" (aging, purge, recycle) means OpenCTEM scans in batches and
Tenable.sc keeps only the current one.

## Requirements

Closing
- **R1.** A Tenable.sc finding closes only on a host check of the same machine,
  newer than its last sighting, that proves the check ran and did not find it.
- **R2.** With rotation off, a "mitigated" row or a completed scan may start that
  evaluation. Neither closes anything without the proof in R1.
- **R3.** With rotation on, only a completed scan may start it. A row from a
  rotation repository, or a host missing from Tenable.sc, never does.
- **R4.** Switching rotation on or off closes nothing and loses nothing.
- **R5.** An open finding says when it was last checked and why it is still open.

Configured scope
- **R6.** A sync reads the scan definitions the connector may see and what they
  use. It replaces the last read only when all of it arrived.
- **R7.** What the API key cannot read is named. An object that is absent from an
  incomplete read is unknown, not gone.
- **R8.** A pulled target never widens scanning by itself: reading, updating or
  returning an object creates no scope entry, no approval and no scan.
- **R9.** Pulled scan targets that are not in scope are listed as waiting. A person
  who may change the scope adds them through the same checks as any entry, at
  most 200 at a time ("Select all" takes up to that many). One line says how many
  wait. A sync sends at most one notice, and none when nothing new waits.
  Repository and zone ranges are shown, never offered. A target that matches an
  exclusion is not offered: it shows "Excluded by your scope rules".
- **R10.** An entry added this way keeps its source. When Tenable.sc no longer
  lists that source, the entry stays active and is flagged, and administrators
  are told once.

Coverage
- **R11.** Each asset has one state per connector, computed after a sync and
  nightly: scanned, a target but never scanned, only in a repository range, not
  covered, or unknown. "Not covered" needs a complete read, including every asset
  list a scan uses; otherwise unknown. An asset that matches an exclusion shows
  "Excluded by your scope rules" instead. Assets hidden as out of scope, as the
  out-of-scope spec defines them, are left out of "Not covered".
- **R12.** Two lists: assets no Tenable.sc scan targets, and hosts first seen in
  Tenable.sc. Both are lists only: nobody is notified. A host not seen for 90 days
  is flagged. No state closes a finding.
- **R13.** One organization never sees another's scope, coverage or counts.

## Acceptance scenarios

1. **Mitigated without proof** (R1, R2). Given rotation off and an open finding,
   when Tenable.sc marks it mitigated and the host's last login failed, then it
   stays open with "Login failed, local checks not run".
2. **Mitigated with proof** (R1, R2). Given the same finding, when a newer check of
   the same machine logged in, ran the check and did not find it, then it closes
   through the organization's closing mode, with that check as evidence.
3. **Rotated out** (R3). Given rotation on and a host removed from Tenable.sc, when
   a sync runs, then its findings stay open and keep their last check.
4. **Rescan in a batch** (R1, R3). Given rotation on, when a batch scans the same
   machine and proves the fix, then the finding closes, even if the host now
   reports nothing else and sits in another repository.
5. **Another machine on the address** (R1). Given a new host id on the same address,
   when its scan is clean, then the old machine's findings stay open with
   "Different machine at this address".
6. **Mode switch** (R4). Given one finding with proof and one without, when rotation
   is turned on or off, then nothing closes until a check is evaluated, and the
   same evidence gives the same answer in both modes.
7. **Partial read** (R6). Given a stored scope, when one part of a new read is lost,
   then the stored scope is unchanged and the page says the read was incomplete.
8. **Key loses access** (R7). Given stored scans, when the key may no longer read
   scans, then none is marked gone and the page says "This key cannot read scans".
9. **New wide target** (R8). Given a scan of `192.0.2.0/24` that is not in scope, when
   it is pulled, then no scope entry exists, an active scan of an address in it is
   refused as before, and the target is listed as waiting.
10. **Added by a person** (R9). Given that target, when a person with scope rights
    adds it and confirms their sign-in, then one entry exists with its source and
    their name in the audit log. A denied or too wide range is refused on its line
    and the rest is added.
11. **No right to change scope** (R9). Given a member without that permission, when
    they try to add it, then 403 and nothing is stored. Under Strict approval it
    becomes a request, as for any entry.
12. **Gone from Tenable.sc** (R10). Given an added entry, when a complete read no
    longer lists its scan, then the entry stays active, shows "Gone from Tenable.sc"
    with the date, and one notice is sent.
13. **Never scanned** (R11, R12). Given an asset inside a scan target with no host
    check, then it reads "In a scan target, never scanned" and closes nothing.
14. **Not covered or unknown** (R7, R11). Given an asset in no target, then it reads
    "Not covered" after a complete read, and "Unknown" after one with a gap.
15. **A list the key cannot read** (R7, R11). Given a scan that targets an asset list
    the key cannot read, and an asset in no other target, then the asset reads
    "Unknown", never "Not covered".
16. **Excluded target** (R9, R11). Given a pulled target that matches an exclusion,
    then it is not offered and not counted as waiting, "Select all" leaves it out,
    and it shows "Excluded by your scope rules". An asset hidden as out of scope is
    not in the "Not covered" list.
17. **Many waiting targets** (R9). Given 450 waiting targets, then the page says 450
    wait and "Select all" takes 200. A sync that brings new ones sends one notice;
    the next sync with nothing new sends none.
18. **Two organizations** (R13). Given both have a connector and the same private
    address, when B asks for A's scope object, asset coverage or lists, then 404 or
    B's own rows only, and A's counts do not change.
19. **Older connector** (R6). Given a connector that does not know these parts, when a
    sync is due, then it is not asked for them and the sync succeeds.

## Permissions and isolation

- Who may do it: read the configured scope with `integrations:read`; add targets
  with `attack_surface:scope:write`, a recent second factor and the approval mode; coverage of an
  asset with `assets:read`.
- Data scope: coverage and both lists show only assets the person may see. An asset
  outside it answers 404. Counts follow the same limit.
- Another organization: 404. Every query filters on the organization.
- What could be abused: a hostile connector can misstate its own organization's
  scope. It cannot add an entry (R8), scan, or close without a matching check (R1).
  Its input is parsed again and capped. The API key's own rights in Tenable.sc are
  the boundary between organizations that share one Tenable.sc.
- Audit: `integration.scope_pulled`, `scope_target.created`,
  `scope_target.source_gone`, and each close with its host check.

## Data

- Migration: two new tables for the configured scope; one new table for coverage;
  two nullable columns on `scope_targets` (source, gone since). No rewrite.
- Existing data: unchanged. Nothing is deleted by a read.
- Size: per organization 5,000 scans, 50,000 ranges, 100,000 names, 100,000 assets.
  Over a cap the rest is reported as left out, with the count. Coverage of 100,000
  assets is computed in under 10 s; an asset read stays under 50 ms.

## Interface

- `GET /integrations/{id}/scope-objects`, `GET .../scope-objects/{object_id}`,
  `POST .../scope-objects/{object_id}/scope-entries`, `GET /assets/{id}/scan-coverage`.
- Scope page, "From Tenable.sc": per connector, last read, what the key cannot read,
  waiting targets with **Add to scope**.
- Asset page: "Covered by <scan>, last checked 3 days ago", "In a scan target, never
  scanned", "Not covered", "Unknown", with **Scan now** when allowed.
- Finding page: "Last checked <date>. Still open: <reason>".

Wording (the Vietnamese text ships in the web dictionaries with the page):

- From Tenable.sc
- Waiting for you
- Add to scope
- This key cannot read scans
- In a scan target, never scanned
- Gone from Tenable.sc
- 450 targets waiting
- Excluded by your scope rules
- Still open: login failed, local checks not run

Reading the scope is on when the connector supports it; its owner can turn it off
with `read_scope: false`. No new rule blocks anyone.

## Out of scope

- Adding pulled targets automatically. The existing setting that adds the exact
  public names and addresses a sync found is unchanged.
- One Tenable.sc connection managed by the installation for several organizations.
- Separate networks with the same private range: a doubtful match stays open.
- Compliance results, and closing because a port is closed.

## Open questions

| Question | Answer |
|---|---|
| Add targets automatically within the caps? | No (R8). |
| Days until a host counts as not seen? | 90. A flag only. |
| Does a closed port prove a fix? | No, it proves nothing. The reason is shown. |
| Which fields does a real Tenable.sc return for policies, computed lists and scan times? | Needs a real console. Until then a missing field reads as unknown and the finding stays open. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `pkg/domain/vaevidence` `TestVerify`; `internal/app/ingest` `TestVAEvidence_MitigatedNeedsAHostCheck`, `TestVAEvidence_HostCheckWithoutFindings` |
| R2 | `internal/app/ingest` `TestVAEvidence_MitigatedNeedsAHostCheck`, `TestVAEvidence_ReevaluateMitigatedAfterTheSync` |
| R3 | `internal/app/ingest` `TestVAEvidence_RescanClosesOnlyProvenFindings` |
| R4 | `internal/app/ingest` `TestVAEvidence_ModeSwitch` |
| R6 | `tests/integration` `TestConnectorScope_FromTheConnectorsOwnOutput`, `TestConnectorScope_OnlyACompleteReadRemoves` |
| R7 | `tests/integration` `TestConnectorScope_OnlyACompleteReadRemoves` |
| R13 | `internal/server` `TestCrossOrg_Matrix_Untraced` (configured scope; coverage to add) |
| R5, R8 to R12 | To write first, from scenarios 9 to 18 |
