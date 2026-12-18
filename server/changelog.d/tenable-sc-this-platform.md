### Added: Tenable.sc from this platform, with no connector to install

- A single-organization installation can run the Tenable.sc connector itself: a Tenable.sc integration with placement `platform` takes the Tenable.sc address, an optional CA, the repositories (and, for scans, policies, scan repositories and zones) and the API keys in the console. The keys are stored encrypted, are write-only, and reach only the installation's own connector, sealed per job as a `connector_key` secret. Syncs and scans carry the endpoint in the signed job.
- The installer issues the connector's enrollment token with `bootstrap-admin connector-token` once the organization exists. The sensor that enrolls with it is designated as the installation's own connector (Tenable.sc connector jobs only, trusted, may receive credentials), with a critical audit entry.
- `GET /api/v1/integrations/tenable-sc/placement` says whether "This platform" is available, or why not (`not_installed`, `not_enrolled`, `offline`, `several_organizations`).
- With more than one organization, "This platform" is refused on save, sync, scan and key delivery (`PLATFORM_CONNECTOR_UNAVAILABLE`); those installations use a connector of their own. No shared-sensor rule changed.
- Connector jobs of a connector of the organization's own are unchanged and carry no `secrets` member.
- Docs: server/docs/architecture/tenable-sc-connector.md
