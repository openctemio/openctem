### Behaviour change: scans close what they no longer find, by default

- `INGEST_COVERAGE_AUTO_RESOLVE`, `INGEST_SOURCE_RESOLVE` and `INGEST_VEX`
  now default to `enforce` (they were `dry_run`, so on an install that did
  not set them no finding was ever closed by a scan). The organization's
  closing mode (Settings > Finding lifecycle, "Closing mode") then decides
  each finding:
  - a full, covered scan that no longer sees a finding closes it in `auto`;
    critical, P0 and KEV findings are proposed in Ready to close instead
    (unless the organization turned on closing them automatically); `review`
    proposes every close; `off` keeps every finding open;
  - a connector (Tenable.sc) that reports a finding mitigated now passes the
    same closing mode (method `source_reported`): `auto` closes, `review`
    proposes, `off` keeps. Before, under `enforce`, it closed without
    reading the closing mode;
  - a VEX `not_affected` statement opens a false-positive request that a
    person with `findings:approve` decides; it never sets the status.
- Unchanged: the guard that holds a run which would close too many findings
  at once, the template-release and coverage checks, human-source findings
  (pentest, manual, bug bounty, red team) never closing by absence, and the
  audit entries (`ingest.coverage_auto_resolved`, `ingest.source_resolved`
  with a new `proposed` count, `ingest.vex_applied`).
- **Upgrade note:** on every install that did not set these variables, the
  first covered scan after the upgrade closes (or proposes, per the
  organization's closing mode) the findings it no longer sees, connector
  "mitigated" rows close or propose their findings, and VEX statements open
  false-positive requests. Installs that set a value keep it. To keep the
  old behaviour, set `INGEST_COVERAGE_AUTO_RESOLVE=dry_run`,
  `INGEST_SOURCE_RESOLVE=dry_run` and `INGEST_VEX=dry_run` (or `off`) on
  the API. An organization keeps findings open by setting its closing mode
  to "Off", or sends every close to a person with "Review".
- Docs: server/docs/architecture/finding-verification-plan.md
