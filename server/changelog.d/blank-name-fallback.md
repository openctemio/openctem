### Fixed: a record with an empty name is never a blank row, card or title

- A workflow, priority rule, credential, pentest template, ticket field mapping, remediation task or custom role whose name is empty or only spaces showed a blank name cell, a phone card with no title or a detail sheet with no title. It now shows muted words that name the kind of record ("Untitled rule", "Untitled template", ...), so the row can be read and opened.
- The shared name parts of every list (the row name link, the two-line name cell, the detail sheet title and the phone card title) do this for any list: a page that forgets still gets "Untitled".
- Docs: none (presentation of existing pages; no behaviour or API change)
