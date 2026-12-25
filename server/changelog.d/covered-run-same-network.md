### Changed: automatic closing compares the scan zone for internal addresses

- An internal address in another scan zone is another machine, so a finding there closes only when both scans ran in the same zone, or both in none. A name counts as internal when any address known for it is, or when none is known. Public addresses are not affected.
- Docs: server/docs/architecture/finding-closure.md
