# An export holds everything it claims to hold

## Problem

The CSV of the asset inventory and of the external attack surface walked the list by page
number until `total_pages`. The list counts to 10,000 and no further, so with more assets the
file ended there, and nothing said so.

## Requirements

- **R1.** An export of a list holds every row the filter matches, up to its limit (50,000 for
  assets). It reads to the end the server states (no `next_cursor`), never to a total.
- **R2.** A row added, deleted or changed during the walk neither repeats nor drops another
  row. Assets are therefore read in the order of their id.
- **R3.** An export that stops at its limit says so before the download, and in the file name
  (`assets-first-50000-...csv`). A list of exactly that length claims nothing.
- **R4.** When a page cannot be read, no file is saved. The message says at which row of how
  many it stopped; a total that stopped counting reads "10,000+".
- **R5.** The rows are sorted by the same fields and directions as the list on screen, equal rows
  by id. The browser sorts them, because they are read by id (R2). How text sorts depends on how
  the database was set up, so the first page read by id says it (`text_order`): `bytes`, as with
  the PostgreSQL image we ship, gives exactly the list's order; with `language` a name with
  punctuation may still stand a little differently.
- **R6.** A streamed export (findings, audit log, AI check) that cannot be finished, or is cut by
  the time limit, breaks the connection. The browser saves no file and an API client gets a
  transfer error. Other responses keep their normal end. A finished findings or AI check export
  sends its number of rows after the last one.
- **R7.** The findings export of a Test campaign holds at most 10,000 findings. With more, the
  page says so before the download, and the file name does. Its rights do not change.

## Out of scope

- The findings export runs on the server and holds at most 10,000 rows. Its file name says so
  when it is that long.
- Exposures and credential leaks are read by page number: R1, R3 and R4 hold, R2 does not.
