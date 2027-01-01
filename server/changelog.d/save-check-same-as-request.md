### Fixed: An address that only the proxy can resolve can be saved

- Behind a proxy, on a server with no DNS for outside names, saving an integration, a storage endpoint, an AI server or an identity provider address refused names that a request would have reached. The save check uses the same decision as the request: a known service of that kind, or a name on the list of names the proxy may look up, can be saved.
- Docs: docs/architecture/outbound-requests.md
