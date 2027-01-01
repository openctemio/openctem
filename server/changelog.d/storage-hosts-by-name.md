### Changed: Other AWS hosts must be added to the list of names the proxy may look up

- Amazon S3 endpoints are still reached through the proxy without setup. Where the server cannot resolve names itself, other AWS hosts must be added to the list in Outbound connections.
- Docs: docs/architecture/outbound-requests.md
