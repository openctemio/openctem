### Fixed: database read and write errors are no longer lost

- Twenty-one list reads (automation nodes, edges and step runs, scans, scanner templates, branches, finding comments, audit log views, asset identifiers, priority rules, compensating control links) now check for an error after reading their rows, so a read that breaks part way returns an error instead of a short list that looks complete.
- Writes made after an earlier failure now report their own error instead of dropping it: marking a scan run or a workflow run failed, marking an AI triage job failed when it cannot be queued, giving back a report segment reservation, removing a partly created integration, group, managed role, workflow or template copy, and saving the threat alert planner position. Where the write follows an error that is returned, both errors are returned together; where nothing is returned, the failure is logged with the record it concerns.
- Best-effort writes that used to drop their error (grant revocation on a refused or reused credential, last-used times, state history, sync requests, rule status) now log it.
- A test in the unit suite fails the build on a rows loop without an error check, and on a repository write whose error is discarded in an application service.
- Docs: none (correctness fix; no API, setting or behaviour change apart from errors that were lost being reported)
