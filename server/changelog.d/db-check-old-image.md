### Fixed: an older pinned image now says what to do

With `API_VERSION` or `MIGRATIONS_IMAGE` pinned to a release older than the
compose file, the stack stopped at `db-check` with only
`unknown command "check"`. The job now also says to remove the override, or to
use that release's own `docker-compose.yml`.

Docs: server/docs/deployment/docker.md
