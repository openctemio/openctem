### Fixed: trends count in UTC days, weeks and months

- The risk trend, its scoring changes, the score change in the executive summary, findings per
  month, new and fixed findings per week and asset activity per day took their periods from the
  database session's time zone. With a database outside UTC, items near midnight landed in the
  neighbouring day, week or month. They now use UTC. Nothing changes for a database in UTC.
- Docs: none (figures are corrected; nothing to configure)
