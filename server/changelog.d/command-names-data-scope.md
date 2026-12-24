### Changed: a sensor's jobs follow the reader's data scope

- A person with a limited data scope sees, in a sensor's jobs and in `GET /commands`, the targets they can see and how many more there are. Settings, result, error and log open when all targets of the job are in their scope, as for scan runs.
- Health checks, content updates and cancellations are shown as before. Administrators and people with full data access see no difference.
- Docs: server/docs/architecture/scan-run-names.md
