### Behaviour change: organization trust requests answer the same way for every domain and show the other organization once it accepts

- `POST /api/v1/organization/trusts` now answers `202 Accepted` with a pending request for every valid domain, whether or not an organization manages it. The answer carries the new `domain` field (the domain asked for), and `organization` stays empty until the other organization accepts.
- The trusts list, a settings change and the asking organization's audit log show the domain asked for, and the other organization's name only after it accepts. Settings > Trusted organizations shows a sent request as "Request sent" under its domain.
- When the other organization declines, the request stays pending on the asking side. Withdrawing a request that is still pending no longer sends a notice.
- An organization can send at most 10 trust requests in 24 hours, withdrawn ones included (`429` above that). The other organization is told about requests from one organization at most once in 7 days.
- Migration `20261130030215_trust_request_answers` adds `tenant_trusts.home_domain`, lets `home_tenant_id` be empty for a request no other organization sees, and adds `tenant_trust_request_log`.
- **API note:** clients that expected `201`, or `404` for a domain no organization manages, now get `202` for both.
- Docs: server/docs/architecture/trusted-organizations.md
