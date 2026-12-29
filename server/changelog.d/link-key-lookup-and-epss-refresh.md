### Fixed: applying a scan report stays fast as findings grow, and the EPSS refresh ends

- Looking for findings that are the same issue no longer reads every link key of the organization for each report; it reads only the keys of that report. No migration.
- The EPSS refresh could run without end when a feed score had more decimals than a finding stores. Scores are now rounded to the finding's precision before they are compared and written.
- Docs: none (speed and reliability fix, no change in behaviour or settings)
