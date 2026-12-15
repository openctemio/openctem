### Fixed: query suggestions in plain words, a condition without "findings where", the severity score and Vietnamese sentences for one finding

- Findings, Query mode: after `state=` or `status=` each suggested value shows its plain words beside the token ("dispositioned" Dismissed, "in_progress" In progress), in the reader's language.
- New task from a filter: a condition typed without "findings where", such as `severity in (critical, high)`, is read as that condition instead of a search for its words. When its value is not one of the field, the box says so. The suggested task title follows the latest preview until the person types their own.
- Finding page: the severity control shows the finding's own score, named "CVSS 8.0", and no number when only the finding's CVE has a score. The CVE's score stays under Identifiers and scores.
- Vietnamese: Mark fixed, the exploration result and the scan targets step word a single item as one item instead of "each of the 1" and "them".
- Docs: none (wording and presentation; the query language and API are unchanged)
