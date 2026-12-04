### Fixed: CI uploads key findings on repository paths, not the runner's build directory

- A SARIF file or other tool output a CI job uploads often names files by the job's absolute path (`/builds/group/project/src/a.py`, `/home/runner/work/api/api/src/a.py`, `D:\a\api\api\src\a.py`, `file:///...`). The path was part of the finding key, so the same result became a new finding whenever the runner's build directory changed (a GitLab shell or docker runner puts its slot number in it), every result looked new to the gate, and none matched the finding a scan of the same file from another source had made.
- Every file path of a run's report (location, related locations, data flow, stack frames, dependency locations) is now cut after the checkout directory, found by the repository's own path, and `./x` or `x\y` paths are cleaned. An absolute path that names no checkout directory is kept.
- Upgrade: findings a CI upload keyed on an absolute path before this release stay as they are; the next upload keys the repository-relative finding.
- Docs: server/docs/how-to/connect-ci-pipelines.md (Already have a tool's output file?), server/docs/architecture/ci-runner-identity.md
