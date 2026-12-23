### Fixed: a new problem is no longer hidden by a decision made on another one

- A code finding that was marked not a real issue, accepted or a duplicate keeps that decision for its own code only. When a scanner later reports a problem on the same line without its code, the problem is shown as a new, open finding. It used to take over the old decision when the decided code had moved away.
- A decision made on a finding without code no longer moves to the first code a scanner reports on that line. The result is a new, open finding. It used to take over the decision every time.
- A decision made on a secret known by its mask only (`AKIA****`) no longer moves to the first secret with that mask when a scanner starts to send a keyed hash of the value. Two secrets in one file can have the same mask. The other way round, a scanner that sends the mask only no longer lands on a secret decided by its hash.
- Two weak parameters of one web address (`/search?a=1&b=2`, weak in `a` and in `b`) are two findings. The second one used to be dropped, or hidden behind a decision made on the first.
- A false positive or accepted risk on an address with several parameters no longer covers a result that names its parameter: nothing said which one was judged. With one parameter in the address, the decision stays.
- The decided finding keeps its decision and its history, and the timelines of the two name each other.
- **Upgrade note:** no migration and no data change. A false positive may come back once, linked to its old decision, when a report says for the first time exactly what it is about. If it is the same problem, make the same decision again on the new finding.
- Docs: server/docs/architecture/deduplication.md
