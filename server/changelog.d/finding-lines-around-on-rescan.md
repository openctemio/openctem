### Fixed: a finding seen again gets the lines around its code

- A finding that was first reported without the lines around its code gets them when a later scan sends them. When its code moved, the lines follow the scanner the finding belongs to. A scan that sends none removes nothing; when it reports other lines than before, the old lines around are not shown beside them. They are masked like on the first scan.
- Docs: server/docs/architecture/code-scanning.md
