### Changed: a Domain exclusion also covers the addresses of the name

- An exclusion of kind Domain now also leaves out the addresses the inventory records for the name: as a bare address, a URL or `host:port` on it, an asset or group member, and inside a range. It may leave out more targets than before.
- Other names on the same address stay in scope, and a published shared front end is not left out.
- An address exclusion now also reaches names whose address is recorded on the asset only, and assets of kind host.
- The run, the scope check and the refusal name the exclusion and when the link was last seen.
- The address stays out until the link in the inventory or the exclusion is removed.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/active-probe-gate.md
