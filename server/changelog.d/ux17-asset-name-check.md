### Behaviour change: a typed asset name must be a name of its type

- Add asset and Edit asset check the name for the type and say what is wrong under the field, in English and Vietnamese: a host name for a domain or subdomain, an address for an IP address, a web address for a website, an HTTP service or a discovered URL, host:port for an open port, and a real range for a network written as one. Before, "not a domain !!" was saved as the domain "not a domain" and "999.1.2.3 nonsense" as an IP address.
- `POST /assets` and `PUT /assets/{id}` refuse such a name with 422 `VALIDATION_FAILED` and `details: [{field: "name", message, reason}]`; nothing is stored. API clients that created domains or IP addresses with free-text names get this answer now.
- Unchanged: the documented cleanup (letter case, a scheme, a port or a path around a host name, a trailing dot) is still applied, free-text types (host, application, API, repository, ...) take any name, an edit that keeps the stored name is never refused, and scanners, sensors, connectors and file imports keep every name they report.
- Docs: server/docs/architecture/asset-identity-resolution.md ("Names typed by hand")
