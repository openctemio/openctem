### Changed: bug bounty program entries cover public internet targets only

- A program's in-scope items must be public internet targets. Preview, import, re-import, accepting a program's changed scope and confirming a suggested target answer 400 `PROGRAM_TARGET_NOT_PUBLIC`, naming the items, when an item is or overlaps a private, carrier-grade NAT, loopback, link-local, unique-local, multicast or reserved range, or is a name that exists only inside a network (`localhost`, `*.local`, `*.internal`, ...). A program feed change does not create such an entry. Out-of-scope items are kept as program exclusions. Internal networks go to the organization's scope directly.
- Docs: server/docs/how-to/blocked-target-names.md
