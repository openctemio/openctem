### Fixed: the order of CI runs decides what is newer

- **A finding that comes back is reopened also when the runner's clock is behind or the job of the newest commit reports late.** The order of CI runs is now the pipeline number the code host signed, not the time in the report.
- **A pipeline that is run again no longer undoes newer results.** It adds findings, but reopens nothing that a newer scan no longer reported, closes nothing, removes no package and does not become the branch's last commit. The finding's timeline says "Seen again in an older commit. Not reopened."
- When the runs of a branch crossed, a fixed finding could stay open for ever; the next run now closes it.
- Applies to GitHub and GitLab; other providers keep the order of time.
- Docs: server/docs/architecture/branch-only-findings.md ("Which run is newer")
