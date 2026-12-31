### Fixed: plain defects in the platform console

- The copy button of a new platform sensor's enrollment token copies the whole line, variable name included.
- Read-only settings pages say which role or permission is needed.
- Lists on the access requests, organization modules, audit chain, support view and user sessions pages use the shared table, so they work on a phone.
- "Needs attention" counts the platform sensors that are not online and no longer lists the same outage twice.
- "Refresh dashboard data" moved to the organization page's header.
- An administrator without the users permission no longer gets a failed request on the users page, and a SAML setup page without a public address no longer requests the metadata of one.
- The Alerts page no longer repeats "Alerts reach nobody" above its own list, and the overview's recent activity lists changes only.
- One name for the platform owner role in both languages, the Vietnamese menu has no two rows with the same name, and an organization's Members tab and heading agree.
- Docs: server/docs/architecture/platform-console.md, server/docs/specs/alerts-and-incidents.md
