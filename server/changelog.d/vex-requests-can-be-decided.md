### Fixed: a VEX request can be approved, and ends with its statement

- A false positive a VEX statement asks for on a finding in progress, or with a claimed fix, can now be approved. Before, the request was made and every approval was refused. The organization's finding lifecycle, the second person and the recent sign-in apply as before, and the same change asked for by a person is still refused there.
- Where the organization's finding lifecycle has no move to a false positive, a VEX statement no longer makes a request nobody could approve. The finding still shows the statement.
- A VEX statement that is deleted, ends or no longer covers a finding closes its waiting request, with "The VEX statement was withdrawn" on the finding's timeline. A request another statement still supports stays and names that statement. Decided requests are not touched.
- A daily job closes the waiting requests of statements deleted before this release.
- API: the answers of the VEX statement routes count the closed requests in `applied.withdrawn`.
- Docs: server/docs/architecture/software-components.md
