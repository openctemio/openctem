### Security: the scope check no longer answers from the platform's own network

- A target typed as a URL or `host:port` now follows the rule of a bare name: a single-label host (`https://db`, `https://cache:6379`) is refused as an invalid target, in the scope check, scan create and every dispatch.
- The platform never resolves a name only a network knows (a single label, a special-use suffix such as `.local`, `.internal`, `.svc`, a name in its hosts file) and looks every other name up without the resolver's search domains. Zone routing treats such a name as unresolved unless one of the organization's sensors resolves it; the shared-sensor check treats it as internal.
- The scope check and scan refusals no longer show the address a refused name resolved to (`resolved` is never set).
- Docs: server/docs/architecture/scan-zones.md
