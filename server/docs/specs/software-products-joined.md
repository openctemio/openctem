# When the catalog joins two software products

- Status: Agreed
- Design: RFC-066 (catalog scope), RFC-070 (components)

## Problem

The catalog can learn that two of its products are one. The software rows of one then
move to the other. Where an asset had the same version of both at one place, the row of
the first product was deleted, with the day the software was first seen and every
dependency link it had. Where each product had its own current version at a port, both
stayed current.

It is solved when a join loses nothing an asset's software history held.

## Requirements

- **R1.** The same version at the same place becomes one row. It keeps the earliest
  first sighting, the latest last sighting, the added number of sightings, the evidence
  of the better known row and the licenses, whichever row had them.
- **R2.** The state of the more current row counts: a version that one of the two rows
  holds as current is current.
- **R3.** Dependency links move to the row that stays. A link both rows had is there
  once. None is deleted.
- **R4.** Where both products had a current version at one place, the one seen last
  stays current and the other becomes history, from the time the newer one was seen.
  Packages keep both, because two versions of a package can be installed.
- **R5.** The asset's technologies name the product that stays.
- **R6.** A report that is writing one of the rows finishes first.

## Acceptance scenarios

1. An asset has version 1.0.0 of both, first seen on 1 and 4 January, last seen on 5 and
   9 January, each with dependency links. One row remains, first seen on 1 January, last
   seen on 9 January, with all links.
2. 1.1.0 seen on 2 January and 1.2.0 seen on 6 January at one port: 1.2.0 is current,
   1.1.0 is history since 6 January. The same two in one lock file stay both.
3. Another organization has the same version: its row, dates and counts do not change.

## Permissions and isolation

- Who may do it: nobody by hand. Only the signed catalog and the built-in list join
  products.
- Data scope: rows are paired within one organization and one asset.
- What could be abused: a wrong entry joins two different products. Unchanged: entries
  are signed, limited in number and written to the join journal.

## Data

- Migration: none. Rows deleted by earlier joins are not brought back.

## Out of scope

- An organization's own software rows whose name the catalog learns later.
- Two VEX statements for one subject: the one on the product that stays counts, as today.

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | `TestSoftwareAlias_FoldKeepsFirstSightingAndDependencyLinks` |
| R1, R2, R4, isolation | `TestSoftwareAlias_FoldKeepsWhatBothRowsKnew` |
| R5 | `TestSoftwareAlias_FoldKeepsFirstSightingAndDependencyLinks` |
| R6 | `TestSoftwareAlias_FoldWaitsForAReportThatWritesTheLink` |
