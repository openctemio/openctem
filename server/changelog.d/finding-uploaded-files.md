### Fixed: uploaded files on manual, bug bounty and red team findings open

- The finding page listed uploaded files for these findings, and the attachment routes refused them. Members who may see the finding (findings:read and the finding in their data scope) can now list and download its files; members with findings:write can also add and remove them.
- Pentest findings keep their campaign rules. Scanner findings take no files.
- A file removed from such a finding shows on its timeline with the person. Evidence notes are reached through the evidence routes only, and an API key or a connected application reaches none of these files.
- Docs: server/docs/architecture/file-storage.md
