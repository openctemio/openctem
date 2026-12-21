### Fixed: merge queue entries no longer cancel each other's image builds

- The CI image build lock is per commit. GitHub keeps one waiting job per lock and cancels the others, so two queue entries with the same server files could fail a good pull request.

Docs: server/docs/development/ci-cd.md
