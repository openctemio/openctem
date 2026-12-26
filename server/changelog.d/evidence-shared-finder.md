### Changed: evidence uses the shared secret finder

- Finding evidence is masked with the finder that tickets, notifications, AI prompts and the log use.
- Only the value is hidden. The next parameter, form field or page element stays readable.
- Evidence is also masked when it is read. The stored item does not change.
- The snippet of a web page, the lines and script addresses of a page change, the reason of a retest and the address of a detection are masked when they are read, too.
- The reason of a retest is masked before it goes to a ticket, a notification or a person.
- A value nobody can reveal says so beside it.
- A watched page has not changed when only the way a value is hidden is different.
- Docs: server/docs/architecture/finding-evidence.md
