### Changed: the platform's Tenable.sc connector serves one named organization

- The connector installed with the platform now serves the one organization a platform owner names, whatever the number of organizations. Before, it stopped working when a second organization was created.
- After the upgrade an instance with one organization keeps running. With several, "This platform" stays off until a platform owner names one. The upgrade prints which applies.
- When another organization or none is named, the connector recorded for the previous one is revoked, also for one that only used it before the upgrade.
- The placement reason `several_organizations` is replaced by `not_offered`.
- After changing the organization, run `./tenable-connector.sh` on the host.
- The migration updates one setting row. The API need not stop.
- Docs: server/docs/architecture/tenable-sc-connector.md
