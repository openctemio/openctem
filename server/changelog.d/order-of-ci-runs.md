### Fixed: the results of the newest commit decide

- **The results of an older commit no longer change what a newer scan of the branch found.** They can add findings, but close and reopen nothing, remove no package, and do not become the branch's last commit. The finding's timeline says "Seen again in an older commit. Not reopened."
- **A finding that comes back is reopened by the newest scan that reports it**, whatever the clock of the runner says. The order of CI runs is the one the code host signed.
- The next scan of the branch corrects a finding whose status did not match the newest commit.
- Applies to GitHub and GitLab; other providers keep the order of time.
- Docs: server/docs/architecture/branch-only-findings.md ("Which run is newer")
