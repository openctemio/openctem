### Fixed: enrollment token revocation and expiry also stop requests already started

- A sensor request started with an organization enrollment token is approved only while the token is still valid: revoking the token, its expiry, or (for automatic approval) its creator leaving the organization or having their account suspended now stops requests that were started before and not yet approved. Such requests leave the pending list, and approving one answers 404.
- Docs: server/docs/architecture/sensor-pairing.md (Enrollment tokens)
