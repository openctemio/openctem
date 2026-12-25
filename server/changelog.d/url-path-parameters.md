### Changed: URL and path exclusions also cover a path with parameters

- An exclusion of `https://app.example.com/admin`, or of the path `/admin`, now also covers a URL with parameters in a segment (`/admin;v=1/users`, `/a/..;/admin`) and one with an encoded slash. Runs may leave out more targets than before.
- Docs: server/docs/how-to/mark-out-of-scope.md
