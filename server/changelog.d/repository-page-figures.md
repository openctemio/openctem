### Fixed: the figures on a repository's page cover the whole repository

- **Overview.** Critical and high, SLA overdue and the split by severity were counted from the first 20 findings of a repository, and the number of passed branches from the first 20 branches. The server counts them now, open findings only, also for a repository that is out of scope. Each figure opens the list it counts.
- **Critical and high findings** are asked for as such, so one behind the first page is not missed. "No critical or high severity findings" is said only when the default branch was scanned; otherwise the page names what was not scanned.
- **Components** shows the packages in use and how many have an open finding, counted when the page is read. Without a package list it reads "Not known".
- **Activity** shows recorded changes of the repository, who or what made them and when. It showed the first findings as if they were events.
- **Branches** counts all of them, lists the default branch first and up to 100. A branch that was never scanned has no count instead of 0 findings. The findings of a branch outside the list are the branch's own; the page listed the whole repository under its name.
- A branch in the address that does not exist, and findings or branches that could not be read, are said as such. They looked like an empty list.
- **Last scan** is the newest scan of the repository or of any branch. It said "Never" when only a branch carried the date.
- The change timeline of an asset shows a criticality, an exposure and a data classification in the language of the reader. They stayed in English.
- The language of a repository is shown again.
- Docs: server/docs/specs/repository-page-figures.md
