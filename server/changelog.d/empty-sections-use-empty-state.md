### Fixed: empty sections use the shared empty state

- Empty sections, cards and panels that wrote their own sentence ("No active session.", "No rules: ...") now show
  the shared empty state (a short title, one line on why, at most one action) in both the app and the console:
  user detail, security keys, private networks and platform scan zones in the console; scan approval rules, scan
  window overrides, program scope entries, remediation task findings, the vulnerability page cards, the pentest
  campaign overview, asset, CI, findings, sensor and automation panels in the app.
- On a first run the dashboard shows one prompt with the step that brings findings in, instead of one "No data yet"
  card per widget; a widget that cannot measure its figure says why instead of showing a lone dash.
- A ratchet test refuses a new hand-built empty section; the remaining ones are listed and only go down.
- Docs: none (in-app wording and layout of empty states only)
