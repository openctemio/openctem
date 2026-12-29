### Fixed: My work opens on large data

- With many findings, counting the views could run past its time limit and My work showed "could not load your
  findings" with no list. The list now opens; a count that did not come in time is shown as no number, never 0.
- `GET /api/v1/findings/quick-views` takes `views=` to count named views only. When counting runs out of time it
  answers 200 with the views and their filters and no `count` (it answered 503 before). A client that reads `count`
  should treat its absence as unknown.
- When the finding counts do not come in time, `GET /api/v1/me/inbox/summary` answers with the other queues (it
  answered 503 before): the finding queues and `total` are absent and `not_counted` names the queues. The `my_work`
  tool still lists the findings and says they were not counted in time.
- No migration and no upgrade step. Docs: server/docs/architecture/list-query-contract.md, my-work.md.
