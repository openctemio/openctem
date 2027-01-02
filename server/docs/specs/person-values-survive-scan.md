# A person's value on a finding survives the next scan

- Status: Building
- Design: [finding source records](../architecture/finding-source-records.md)

## Problem

A person corrects the CVE, the CVSS score, the CWEs or the OWASP categories of a finding. The next
scan reports the finding again and may put its own value back, without a word. The person's work is
lost and nobody sees it. It is solved when no scan replaces such a value on any write path, and when
the finding remembers who set it.

## Requirements

- **R1.** A CVE, CVSS score with its vector, CWE or OWASP value that a person set stays when a source
  reports the finding again, also when the person emptied it. What the source said is kept in its
  source record.
- **R2.** A CWE or OWASP category that a person removed does not come back with a report. New ones
  that the person did not remove are still added.
- **R3.** The finding stores who set each of these values and when.
- **R4.** The rule is the same when a stored finding is enriched and when two reports create the same
  finding at once. An empty list or value in a report never empties a stored one.
- **R5.** Values set before this change have no mark. When a report would change one, the finding's
  timeline decides: when a person set the stored value last, it stays and gets its mark.
- **R6.** The first time a source replaces a stored score that has no mark, the timeline gets one
  entry with the old and the new value. Later replacements by a source add none.
- **R7.** The text of a finding that a person entered (source of a person, or created through the
  API) is not replaced by a scanner, also not by one with the same tool name. An empty field is filled.
- **R8.** An edit of the fix guidance writes a timeline entry with the old and the new text.
- **R9.** A merge of two findings keeps what a person set on either. When both have a person's
  value, the surviving finding shows its own, and the other is written into the timeline. This
  includes values without a mark: an older edit (R5) on either finding, and what stands on a finding
  that a person entered. A CVE taken this way brings its figures: EPSS, KEV, exploit feed, priority
  class and deadline are computed again. An edit that read the finding before the merge is refused.
- **R10.** Each source record keeps the CWEs and OWASP categories of its source. A source that
  reported none is told apart from a record made before the columns existed.

## Acceptance scenarios

1. **Higher score from a scanner** (R1, R3)
   - Given a person set CVSS 5.0
   - When a scanner reports 9.8
   - Then the finding shows 5.0 with the person's vector and mark, and the source record 9.8
2. **Value emptied by a person** (R1): the person clears the CVE; the next report names it; it stays empty
3. **Removed CWE** (R2): the person removes CWE-79; the next report has CWE-79 and CWE-89; only CWE-89 is added
4. **Two reports at once** (R4)
   - Given report A is storing a new finding with CWE-79 and report B waits for it
   - When A commits and B goes on with CWE-89, or with no CWE
   - Then the finding has both, or keeps CWE-79
5. **Concurrent creation path after a person's edit** (R1, R2, R4): same result as 1 to 3
6. **Older edit** (R5): scenario 1 and 3 with an edit that has only its timeline entry
7. **Older edit replaced on purpose** (R5): the timeline shows a person's 5.0, the stored score is
   7.0; it is not the person's, so 9.8 replaces it
8. **First replacement** (R6): 5.0 without any trace of a person, then 7.0, then 9.8: one entry, 5.0 to 7.0
9. **Entered by a person** (R7): the same tool reports the same finding with another title; the title stays
10. **Fix guidance** (R8): the entry names who, the field, the old and the new text
11. **Merge** (R9): the other finding has the person's score, with a mark, from an older edit or
    because a person entered the finding; the surviving one takes score and mark, and the next report
    does not change it. When both have older edits, the surviving one keeps its own
12. **Another organization** (R1, R5): the same finding of another organization is neither read nor changed

## Permissions and isolation

- Who may do it: unchanged. The marks are written by the existing routes; no route accepts them.
- Another organization: every read and write is bound to the organization, the timeline read as well.
- What could be abused: a sensor or an import cannot send a mark, so it cannot make its own value
  look like a person's. A person who could already set a value can now keep it lower than the
  scanner's: the CVE change that lowers the risk tier still needs `findings:approve`, the severity is
  not part of this, and the timeline and the audit log keep the edit.
- Audit: unchanged (`finding.classified`).

## Data

- Migration: three nullable columns without a default, no row is read or changed:
  `findings.detail_origins` (jsonb), `finding_source_records.cwe_ids` and `.owasp_ids` (text[]).
- `detail_origins`: one member for each detail (`cve`, `cvss`, `cwe`, `owasp`) with `by` (`person` or
  `scanner`), `user`, `at`, and for the two lists what the person `added` and `removed`.
- `cwe_ids`, `owasp_ids` of a source record: NULL is "not recorded", `{}` is "the source reported none".
- Size: the timeline is read once for each batch, and only for findings a report would change. An
  insert that meets a stored finding reads it at most once for each finding, and only when the
  report would change its classification.

## Out of scope

- A page to edit the description of a scanner's finding.
- A scanner that corrects its own CWE replacing only its earlier one: it needs the lists of R10 first.
- Tags.

## Known limits

- An older edit whose timeline entry is missing cannot be told from a scanner's value.
- On the path of two reports at once, R6 writes no entry.
- The highest reported score stays. A source that lowers its own score, also after a correction,
  never lowers the stored one; its source record shows the new score. A person can lower it.
- After a merge made before this version, the timeline does not tell which of the two findings an
  older edit belonged to; the last edit counts.
- A merge does not move the surviving finding to another CVE; the other one is written into the timeline.

## Tests

| Requirement | Test |
|---|---|
| R1 to R3, R5 to R8 | `finding_person_values_db_test.go` (routes), `detail_origin_test.go` |
| R4 | `finding_conflict_classification_db_test.go` |
| R9, R10 | `finding_person_values_merge_db_test.go`, `person_cve_merge_test.go` |
