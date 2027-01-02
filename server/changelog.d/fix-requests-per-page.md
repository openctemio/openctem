### Changed

- Pages ask the API for less when they open. The organization's time zone now
  comes with the session (`GET /api/v1/me/bootstrap`, `time_zone`), for every
  member; the asset pages read whether any scope target is declared from the
  attention summary (`scope_declared`, only with `scope:read`); the Campaigns
  page no longer reads a tab twice when the first tab is empty.
- Docs: none (no change to what a person does on a page)
