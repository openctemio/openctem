### Changed: "Was this us?" reads recorded traffic and scan jobs once

- The lookup answers several questions in one read, and compares target patterns in one normal form. The route and the form of its answers stay as they are.
- At most four lookups run at one time in an API process, two of one organization; one more gets 429 with `Retry-After`, and the page waits and asks again by itself. A time span with more than 200,000 scan jobs is not checked in full: without a match the answer is then "not recorded".
- Docs: server/docs/architecture/scan-run-log.md
