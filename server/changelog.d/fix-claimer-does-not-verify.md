### Changed: "verified" always means a second person

- A fix is verified by someone other than the person who marked it applied. When that person closes the finding alone, it says "Closed by the person who fixed it" on the finding, in the audit log and in reports, not "Security review".
- "Proof needed to close" has a new level, "Every finding": someone other than the fixer closes every finding, whatever its severity. The levels for critical and high findings ask the same for those findings, also for a VEX `fixed` statement. The default, a note is enough, still lets the fixer close; no organization's level changes.
- When nobody else can verify a finding, its fixer closes it. A person can verify through their own role or a team's, while their membership is active and they can open the finding. An organization with a level set can therefore see more findings wait for a second person.
- Docs: server/docs/architecture/finding-status-lifecycle.md, server/docs/architecture/finding-verification-plan.md
