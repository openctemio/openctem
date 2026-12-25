### Fixed: a repository on a code host with its own port is stored once

- Adding, repository import and CI find a stored repository in the same way: by its id or its full path at the same server, port included. Two code hosts on one machine stay two.
- A CI job of Azure Pipelines, CircleCI or Jenkins may check out over an internal port, so it uses the only stored repository with that path on the host whatever the port. When two are stored, the port decides.
- An import that lists no address for a repository keeps the stored one.
- **Upgrade note:** no stored name changes because of the port, and trust rules stay as they are. New repositories are named by host and path; the port is added only when another stored repository has the same host and path. Repositories that are stored twice already stay as they are.
- Docs: server/docs/architecture/ci-runner-identity.md
