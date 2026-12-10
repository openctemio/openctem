### Fixed: a time that was never set shows as empty, not as a date decades ago

- API: optional times that were sent as `0001-01-01T00:00:00Z` when unset (validation evidence start and end, a finding's first detected and last seen, certificate expiry on the system status, the sensor transport check time, credential import date, scan governance facts) are now left out of the response, as their documentation already said.
- Web and console: every shared date and relative-time formatter treats a missing, invalid, zero (0001-01-01) or epoch (1970) time as no date, so tables show the empty cell instead of "almost 57 years ago" or "Jan 1, 1970" (wordlists, detection rules, import and ticket mappings and every other list using the shared formatters).
- A server test fails on a time field whose `omitempty` has no effect, and on a new handler time named like an optional moment that is not omitted when unset.
- Docs: none (correctness fix of existing pages and responses; the documented fields already said they are absent when unset)
