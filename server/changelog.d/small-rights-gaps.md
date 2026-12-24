### Fixed: Six places that did not follow the rules their neighbours follow

- Importing a scan file that can close findings now asks for the same re-verification as closing them in bulk, when the organization has turned that on. Previews, people who may not verify findings, and API keys are not asked.
- Stopping an organization's scheduled deletion asks for the sign-in that organization requires (two-factor, single sign-on).
- A sensor that was revoked stays revoked: a change made at the same moment is refused.
- A repository name typed by hand is always read as one repository at GitHub and Bitbucket.
- A failed bulk sync of repositories and a failed CSV import answer with a plain sentence; the technical cause is in the log.
- Content catalog, wordlists and detection rules follow the Scanner Templates module: hidden and refused when an organization turned it off.
- Docs: architecture/finding-import.md, architecture/ingest-receipts.md, architecture/organization-deletion.md, architecture/authorization-matrix.md, architecture/content-catalog.md, architecture/wordlists.md, architecture/rule-packs.md
