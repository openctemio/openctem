### Changed: program scope sync reads public addresses only

- A bug bounty program's scope file and researcher API are read from public addresses only. A private network range an operator opened for the installation's integrations no longer applies to a scope file URL: a URL on a private address, or on a name that resolves to one, fails with "could not connect".
- Docs: server/docs/architecture/bounty-programs.md
