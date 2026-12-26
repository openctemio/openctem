### Fixed: a repository kept in scope by a CI/CD connection leads to that connection

- Scope: the row's action opens its own connection, on the tab where a repository is blocked, instead of the list of connections. With several connections, each has its action.
- The row names its path and its connection once, and `/*` reads "every repository under ...".
- `409 CI_TRUST_MANAGED` says what to do and lists the connections (`details.connections`: `id`, `name`).
- CI/CD: the Block confirmation says when another connection may still let the repository in.
- Docs: server/docs/architecture/ci-runner-identity.md
