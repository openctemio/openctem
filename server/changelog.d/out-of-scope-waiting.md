### Fixed: an exclusion that waits for approval is no longer shown as done

- Where an exclusion needs approval, marking a machine out of scope said "1 exclusion added" although scans could still reach it. The notice now says that it is not in effect yet, that scans can still reach it until somebody approves, and who can approve. The same notice is used on assets, the Scope page, a provider's edge address and a new scan.
- The new scan page keeps its warning about a sensor's own addresses until their exclusion is in effect.
- A name that is on the out-of-scope list but was lifted or has ended is no longer called "already excluded".
- Someone with limited access is told only of the approvers who have access to all assets, for entries in scope and out of scope.
- API: `POST /scope/exclusions` and `POST /scope/exclusions/bulk` answer with `approval` (how many members can approve, and their names for callers who may see the members) while something waits.
- Text about something out of scope no longer promises that no scan reaches it: no new scan starts, and one that is already running may still finish.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/specs/out-of-scope-waiting.md
