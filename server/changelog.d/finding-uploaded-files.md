### Fixed: uploaded files on manual, bug bounty and red team findings open

- The finding page listed uploaded files for these findings, and the attachment routes refused them. Members who may see the finding (findings:read and the finding in their data scope) can now list and download its files; members with findings:write can also add and remove them.
- Pentest findings keep their campaign rules. Scanner findings take no files.
- Docs: server/docs/architecture/file-storage.md
