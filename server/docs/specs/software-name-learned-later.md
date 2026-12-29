# A software name the catalog learns later

- Status: Draft
- Design: RFC-066 (catalog scope), RFC-094 (packages)

## Problem

Software whose name the shared catalog does not know gets a row that only the
organization has, and is not checked against vulnerabilities. When the catalog
learns the name, the old row stays as it is and the next sighting makes a second
one. The asset then shows the same software twice, one of them never checked.

It is solved when, after a catalog update, each asset has the software once, with
its history, and it is checked.

## Requirements

- **R1.** When the shared catalog knows the name or CPE of an organization's own
  software row, that software moves to the shared product. The rule is the one a new
  sighting already follows (`SoftwareRepository.Resolve`), never a second one.
- **R2.** Only the signed catalog and the built-in list can cause a move. Nothing an
  organization, a sensor or a report sends can.
- **R3.** A package (npm, PyPI, ...) moves only for a reviewed catalog entry, because
  an internal package can share the name of a public one.
- **R4.** The same version at the same place becomes one row: the earliest first
  sighting, the latest last sighting, the stronger evidence, the added number of
  sightings. A row that is no longer used stays in the history as such.
- **R5.** When the two rows are current at the same place with different versions, the
  one seen last stays current and the other becomes history. Packages keep both,
  because two versions of a package can be installed.
- **R6.** Findings, decisions, false-positive marks, VEX statements, dependency links
  and the asset's technologies follow. Where both products have a VEX statement for
  the same subject, the newer one counts and the other stays in the audit log.
- **R7.** Moved software is queued for the check. Until then it says "Waiting to be
  checked".
- **R8.** It runs in the background after a catalog update, per organization, in
  batches of at most 500 assets, and goes on where it stopped. A sighting at the same
  time is neither lost nor refused.
- **R9.** Each organization gets one audit event per moved name: the name, the shared
  product, how many assets.
- **R10.** When the catalog joins two shared products, the software rows follow the
  same rules (R4 to R6) through the same code: the earliest first sighting is kept
  and dependency links are moved, never deleted.
- **R11.** Nothing about an organization's own names leaves the installation.

## Acceptance scenarios

1. **Learned** (R1, R4, R7): software "next.js" 14.1.0 on two assets, own row. The
   catalog learns the name. Each asset has one row on the shared product with the old
   first sighting, waiting to be checked.
2. **Already twice** (R4, R5): an old own row 14.1.0 and a newer shared row 14.1.0
   become one. With 14.1.0 and 14.2.3, 14.2.3 is current and 14.1.0 is history.
3. **Internal package** (R3): an own npm package shares its name with a public one,
   no reviewed entry. Nothing moves.
4. **Packages with links** (R6): two versions, dependency links on both. All links are
   there afterwards; the finding and its false-positive mark too.
5. **At the same time** (R8): a report names the software during the move. Afterwards
   there is one row, with that sighting.
6. **Stopped half way** (R8): the next run finishes; nothing is counted twice.
7. **Two shared products joined** (R10): an asset has the same version of both at one
   place, each with dependency links. One row remains, with the earlier first sighting
   and all links; a link that both had is there once.
8. **Another organization** (isolation): its own row of the same name moves in its own
   run. Neither sees that the other had it.

## Permissions and isolation

- Who may do it: nobody by hand; a background job.
- Data scope: unchanged. Every statement carries one organization.
- Another organization: the shared product gets only the version text, as with any
  sighting of shared software today. Names, assets and counts stay in the
  organization's rows.
- What could be abused: a wrong catalog entry joins two different products. The entry
  is signed, packages need a reviewed one, and the audit event says what moved. A
  private name that equals a public one is taken for the public software; a new
  sighting is already treated so.
- Audit: `software.name_recognized`, per organization.

## Data

- Migration: none. The own product row stays, without software, so that a report
  running at the same time does not fail; the next run removes it when nothing names it.
- Existing data: names learned before this change move in the first run.
- Size: found through `idx_asset_software_product_id`. Measured before release: first
  run at 100,000 software rows, and the time one asset is locked.

## Interface

No new page. The audit log names the event.

## Out of scope

- Adding names to the catalog.
- Undoing a move by a button.

## Open questions

| Question | Answer |
|---|---|
| Does joining two shared products follow the same rules? | Yes, in this change, red test first (R10) |

## Tests

| Requirement | Test |
|---|---|
| R1, R4, R5 | database tests of the move, one per scenario |
| R2, R3 | an organization's own alias and an unreviewed package entry move nothing |
| R6 | links, findings, VEX, technologies after the move |
| R8 | a sighting during the move (fixed order, then 20 parallel rounds); stop and go on |
| R10 | database test: links and first sighting after `ApplyFeedAliases` joins two products |
| R9, isolation | two organizations with the same own name |
