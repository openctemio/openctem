### Fixed: a new copy of a decided code snippet is no longer hidden in pull request scans

- A pull request scan that reports only what the change added (CTIS `coverage_type: incremental`), or any partial scan that reports fewer copies of a snippet than the default branch has, could give a new copy of a snippet the key of a stored copy. When that copy was marked a false positive, accepted or a duplicate, the new result was hidden from the job's output and left out of the gate. Such a result now gets a key of its own: it is shown, judged as new, and never touches the other copy's decision.
- A report that claims a full scan of a branch other than the default one is read as partial for this check.
- No migration and no backfill.
- Docs: server/docs/architecture/deduplication.md ("Twin snippets in diff and partial scans")
