### Added: a check against values written into SQL text

- API CI fails when a new `pq.QuoteLiteral` takes a value that is not a
  constant, or a formatted SQL statement puts `%s` inside quotes.

- Docs: server/docs/development/ci-cd.md
