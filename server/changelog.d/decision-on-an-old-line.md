### Fixed: a new code problem is no longer hidden by a decision made on another one

- A code finding that was marked not a real issue, accepted or a duplicate keeps that decision for its own code only. When a scanner later reports a problem on the same line without its code, the problem is shown as a new, open finding. It used to take over the old decision when the decided code had moved away.
- When a scanner starts to send the code, a decision made without it moves along only when nothing is in doubt: the report shows one result of that rule in the file, one such finding is stored, and both are on the same line and the same branch. This works for a scan of a sensor sent in one piece and for a CI job that scanned the whole default branch. It used to move every time.
- In every other case you are asked once again: the result is a new, open finding. The decided finding keeps its decision and its history, and the timelines of the two name each other.
- **Upgrade note:** no migration and no data change. When a scanner starts to send the code, often after an upgrade of the scanner, you can be asked once again about a code finding that was decided without it. This happens with:
  - a file you import (CSV, SARIF or another export) and a tool's file uploaded by a CI job
  - a CI job that scanned a change, or not the whole repository
  - a scan of another branch than the default one
  - a sensor report so large that it is sent in parts
  - a sensor report that arrives late, was made outside the network, or was held and then accepted
  - a sensor or a CI job that does not say what it covered, that names a target it did not finish, or one of whose findings was refused
  - a file with several results of the rule, or with several findings of the rule stored without code
  If it is the same problem, make the same decision again on the new finding. This happens once per finding.
- Docs: server/docs/architecture/deduplication.md
