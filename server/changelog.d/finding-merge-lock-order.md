### Fixed: merging duplicate assets no longer fails while findings are being written

- Merging assets or repositories, and folding or unfolding version-match findings of one host, could fail when a scan import or the priority pass wrote the same findings at that moment. These merges now take their findings in the order every other write uses, and run again as a whole when they still meet a conflict.
- Accepting a remediation suggestion while somebody creates a task for the same fix no longer makes the two wait for each other.
- Docs: server/docs/architecture/deduplication.md
