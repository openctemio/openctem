### Fixed: the repository page shows only what is known

- **No invented default branch, visibility or author.** A repository that only reports through CI was shown with the default branch `main`, as private and with the author "unknown". The page now names a default branch or a visibility only when a scan, a signed CI token, the code host or a person said it; otherwise it says "Default branch not known" and offers to set it.
- **The scan state and time of a branch come from its last CI run or scan.** Branches scanned only by CI were shown as not scanned. Nothing is migrated: existing branches are right after the upgrade.
- **The page asks when the default branch looks wrong**: when the code host names another one than the one a person chose, or when it was never scanned while another branch was. Nothing changes by itself.
- **The default branch can always be changed**, from the row of another branch or the menu of the page, by anybody who may change assets. A branch that was never scanned is asked about once more, so a mistyped name is seen.
- A report of the same commit no longer removes a stored author or message, and the time shown for a commit says "reported".
- The boxes for comparing branches are shown for two branches or more. Counts on the tabs are totals, not the number of rows loaded.
- **"Compared with default" shows a figure only when both branches were scanned alike.** A branch whose scan covered only a part, or whose results were not all stored, looked better than the default branch. It now reads "Not comparable", with the reason.
- A repository can be archived from its Settings tab.
- API (additive): the branch list takes `exact_name` (the whole name, case-sensitive; `name` finds a part of it) and `can_be_default=true` (no pull or merge requests, forks or tags); `default_branch` and `visibility` are absent from `GET /assets/{id}/full`, `GET /assets/{id}/repository` and the repository list while they are not known; `host_default_branch` is present when the code host names another default branch.
- Upgrade: migration `repository_host_default_branch` adds one empty column. The default branch a code host names is filled with the next repository sync, CI run with a GitLab connection, or GitHub webhook.
- **Upgrade note:** A default branch or visibility that nobody named now reads "not known" on the repository page. A script that reads `default_branch` or `visibility` from `GET /assets/{id}/full`, `GET /assets/{id}/repository` or the repository list must accept that they are absent.
- Docs: server/docs/architecture/branch-only-findings.md
