### Fixed: organization URLs keep Vietnamese letters; field search puts the exact match first

- The URL suggested from an organization's name (and the slugs of new roles and teams) keeps the letters of names with marks: "Công ty Cổ phần An ninh Mạng" gives "cong-ty-co-phan-an-ninh-mang" (it used to drop the accented letters), and a long name is cut on a whole word.
- Search in pickers built on the shared command list (Add filter on Findings, the inventory filter bar, the owner and time zone pickers) shows only entries that contain every word typed and puts the one that starts with the query first: "sever" now selects Severity, not "Used in ransomware (KEV)". Vietnamese entries match text typed without marks, "đ" included.
- The only owner of an organization gets a "Transfer ownership" button next to "Transfer ownership to another member first."
- Docs: none (no setting or workflow changes)
