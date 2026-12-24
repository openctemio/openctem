### Fixed: Six places that did not follow the rules their neighbours follow

- Importing a scan file that can close findings now asks for the same re-verification as closing them in bulk, when the organization has turned that on. Previews, people who may not verify findings, and API keys are not asked.
- Stopping an organization's scheduled deletion asks for the sign-in that organization requires. A rule nobody can meet while it is closed, such as single sign-on, is replaced by a fresh sign-in, so an owner is never locked out.
- A sensor that was revoked stays revoked: a change made at the same moment is refused.
- A repository name typed by hand is always read as one repository at GitHub, Bitbucket and Azure DevOps, also when creating issues.
- A failed bulk sync of repositories and a failed CSV import answer with a plain sentence; the technical cause is in the log.
- Content catalog, wordlists and detection rules follow the Scanner Templates module: hidden and refused when an organization turned it off.
- **Upgrade note:** organizations without that module (it is not part of the Minimal, Asset Inventory and Compliance presets) no longer see these three pages. Nothing is deleted, scans keep running, and enabled wordlists and rules keep being used. Turn on Scanner Templates in Settings, Modules to see or change them.
- Docs: server/docs/architecture/organization-deletion.md, server/docs/architecture/wordlists.md, server/docs/architecture/finding-import.md
