### Fixed: New task from a filter starts empty and says what Create still needs; the CI gate names the EPSS range

- Remediation > Tasks > New task from a filter: the Query box opens empty with an example as its placeholder (it used to hold a real query that typing appended to). Once previewed, the task is named after the query in words ("Fix critical findings") instead of "Fix findings matching a query", and its owner defaults to the common owner of the findings or, when there is none, to the person creating it. While Create task is disabled the dialog says why: nothing can join, no name, no reason for the findings to move.
- CI/CD > Gate > edit a policy: an EPSS threshold outside 0 to 1 says "EPSS must be between 0 and 1" under the field instead of only greying Save.
- Docs: none (dialog defaults and messages only; the task and gate APIs are unchanged)
