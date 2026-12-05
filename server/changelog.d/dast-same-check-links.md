### Changed: two templates that test the same thing show as one issue

- Two nuclei templates that check the same thing at the same address (for
  example `robots-txt` and `robots-txt-endpoint`, which both request
  `/robots.txt`) used to give two findings for one fact. They are now linked
  as one issue (rule `dast_same_check`): each finding keeps its own status and
  history, the original's timeline names the other check, the second raises
  no new notification, and the dashboard counts the issue once.
- The web path tree and the endpoint drawer list such a group as one item at
  its worst severity, with "Also found by" naming the other checks; the
  node counts match the items listed.
- Which templates test the same thing is curated content: a new `families`
  list in the template facts pack (`template-facts-core` 2026.12.1), so the
  list can grow without a release. A template is in at most one family.
- Migration `20261202075851_finding_link_dast_same_check` widens two check
  constraints only (no row is changed).
- **Upgrade note:** findings stored before link on their next scan, or at
  once with `refingerprint -links` (dry run first, then `-apply`).
- Docs: server/docs/architecture/deduplication.md, server/docs/architecture/template-facts.md
