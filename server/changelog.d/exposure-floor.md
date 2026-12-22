### Security: only a person or an inventory source lowers an asset's exposure

- A scan, a CI run, an uploaded file or a feed that calls an asset not reachable from the internet no longer lowers the exposure the asset shows; it can still raise it. The claim is kept and listed under the asset's sources as "Cannot lower". Integrations and trusted collectors lower it as before, and a person's lock still wins.
- A new DNS name that a scan calls not reachable starts with exposure `unknown` instead of `private`.
- Docs: server/docs/rfcs/RFC-069-asset-attribute-reconciliation.md, server/docs/architecture/sensors.md
