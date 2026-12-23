### Changed: one address for every campaign

- A campaign of either kind opens at `/campaigns/<id>`. The old addresses (`/pentest/campaigns/<id>`, `/remediation/campaigns/<id>`, the finding and report links that carry `?campaign=`, and the `?id=` link in notifications) redirect there and keep their tab and query, so links already sent keep working.
- New links everywhere use `/campaigns/<id>`: the web app, notifications and the dashboard.
- New `GET /api/v1/campaigns/{id}` answers the kind of a campaign the caller may read. An unknown id, another organization's campaign, a campaign the caller is not on, and a kind or module the caller may not read all answer the same 404.
- Docs: server/docs/architecture/campaigns.md, server/docs/specs/campaign-address.md
