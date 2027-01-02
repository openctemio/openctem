### Fixed: a scan no longer replaces what a person set on a finding

- A CVE, CVSS score, CWE or OWASP category that a person set or removed stays when a scanner reports the finding again. The scanner's own values stay readable under the finding's sources.
- Values set before this version are recognised by their timeline entry. An edit without such an entry cannot be told from a scanner's value; when a scan replaces such a score, the timeline shows the old and the new one, once.
- Two reports that create the same finding at once are merged; the later one no longer empties or replaces CWEs, OWASP categories, CVE, score or fix advice of the first. The highest score stays; on this path the latest one used to win.
- The title, description and score of a finding entered by a person are no longer replaced by a scanner with the same tool name.
- An edit of the fix guidance is on the timeline with the old and the new text.
- Merging two findings keeps what a person set on either of them. A deadline taken from the merged finding keeps the mark that it was shortened because the CVE is known exploited.
- The migration adds three empty columns and changes no row.
- Docs: server/docs/architecture/finding-source-records.md
