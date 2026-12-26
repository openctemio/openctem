### Fixed: a blocked CI project or group stays blocked after a rename or move

- CI/CD > Connections > New repositories: a block now follows the project and namespace ids GitLab puts in the job token, as well as the path. The list shows the current path of a blocked project or group (`seen_as` in the API).
- A different project that later uses a blocked path is refused too, until you unblock it.
- Migration `ci_block_identity` adds three columns and gives existing blocks their ids where runs, pipelines or the repository asset name exactly one project. The others get theirs from the next refused job; the migration log says how many. A project that was blocked, renamed and accepted again is refused after the upgrade: unblock it if you want its results.
- No downtime: the columns have constant defaults and older servers ignore them.
- **Upgrade note:** A project that was blocked, then renamed and accepted again is refused after the upgrade. If you want its results, unblock it under CI/CD > Connections > New repositories.
- Docs: server/docs/architecture/ci-runner-identity.md
