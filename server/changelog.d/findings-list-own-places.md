### Changed: the findings list no longer waits behind slow figures

- With many findings, the figures of a page (counts, quick views, dashboards) take seconds, and the findings list waited in the same line: 4 requests at a time for each organization. The list now has 4 places of its own.
- Lists and figures of all organizations together use at most 60 % of the server's database connections (`DB_MAX_OPEN_CONNS`), and figures at most half of that. The rest of the product keeps its connections, however many people open slow pages. When every place is taken, a request waits and then gets the same answer as before (503, try again in 5 seconds).
- Docs: `server/docs/configuration/environment-variables.md` (`DB_MAX_OPEN_CONNS`)
