# Nothing measured is not told as good

- Status: Draft
- Design: [dashboard metrics](../architecture/dashboard-metrics.md)

## Problem

An organization that has no assets yet reads "Stale assets 0%, On track", "Risk 0.0 / 100"
and "Nothing needs attention". The numbers are a share, an average or a list of nothing.
A person, and whoever gets the exported summary, believes that the program does well before
it measured anything. It is solved when every such figure says that it is not measured, and
why.

## Requirements

- **R1.** The API returns null for a share, an average or a median that has nothing under it.
  A measured 0 stays 0. The field is always present.
- **R2.** The risk score is null while no asset in view was scanned. It is 0 when assets were
  scanned and none carries risk.
- **R3.** Pages, the reports page, the CSV and the printable summary show "Not measured", or
  an empty cell, with the reason beside it on pages. No color and no tick.
- **R4.** The Prioritize step of the CTEM loop is not measured while no finding was ever known.
  With no open P0 finding but an open known-exploited one it needs attention: never on track, and
  never off track for that alone. It is on track only with neither.
- **R5.** A decision queue of an organization without assets says that there is nothing to
  check yet, and offers the first step. It shows no "All clear". The page keeps its lead
  row, so nothing moves on the way to its neighbours.
- **R6.** All of it is judged on what the reader can see: a person without any asset in their
  data scope gets the same answer, and learns nothing about the others.

## Out of scope

- The target and the thresholds of each figure.
- Stored daily snapshots of the risk score: days before the first asset stay 0 in the trend.
