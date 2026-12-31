### Security: Small groups are folded on dashboards

- Dashboards show a restricted viewer no group of 1 to 4 where the group names
  something (a team, asset, source, campaign and the like): small groups are
  counted in "Other", and a matrix row that still has a small cell shows only
  its total. Fixed scales such as severity, SLA state and age are never folded.
  Rate or duration rows built on fewer than 5 items are left out, and rows cut
  by a widget's row limit are counted in "Other" for everyone.
  - Docs: server/docs/specs/dashboard-names-by-viewer.md
