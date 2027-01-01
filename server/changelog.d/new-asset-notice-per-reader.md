### Security: the new-asset notice follows what each reader may see

- The notice of new internet-facing assets is built for each reader: its text, count, link and push name only the assets that reader may see. A member with a narrow data scope gets a notice for their own new hosts.
- Notices stored before this version have no list of assets: they are shown only to readers who may see the whole inventory.
- Assets still waiting for review are worded as "to review".
- Owners of an asset, a person or a team, are told about their own new internet-facing assets; notification preferences apply.
- The notice is queued in the database: it survives a restart, several server copies send one, and it arrives about 30 seconds after discovery instead of at once.
- Adds one migration (new tables only); the API does not need to stop.
- Docs: server/docs/architecture/notification-system.md, server/docs/architecture/change-detection.md
