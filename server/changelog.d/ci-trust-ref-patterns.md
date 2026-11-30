### Changed: branch and tag patterns in a CI trust configuration reach any depth

- In the **Branches and tags** rule, `**` now works in any part of an entry and any number of times, so `feature/SDLCLAB-*/**`, `team/*/feature/**` and `**/hotfix-*` admit what they say; `feature/**` admits everything below `feature/` (not `feature` itself). Before, `**` worked only alone or at the end after a name without wildcards. Repositories and the ref part of pipeline definitions use the same matcher.
- An entry is limited to 200 characters and 32 parts, and `**` must be a whole part (`a**b` is refused when saved, naming the entry).
- The trust form explains the patterns (every branch `refs/heads/**`, every tag `refs/tags/**`, pull request `pull/*`, GitLab merge request `merge-requests/*`) and has a "Check a branch" box that says which entry admits a name; it uses the server's matcher, tested against one shared fixture.
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/how-to/gitlab-ci.md
