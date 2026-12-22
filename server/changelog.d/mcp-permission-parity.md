### Security: AI connections follow the permissions of the data they return

- `get_asset` returns its findings section, and `search_assets` accepts its `cve` filter, only with `findings:read`.
- The `exec_summary` and `attack_narrative` prompts need `pentest:findings:read` as well as `pentest:campaigns:read`; `finding_writeup` adds a matching template only with `pentest:templates:read`.
- A part you may not read says "no access" and never looks empty.
- `check_scope` is not available while the organization has the scope module off.
- Data scope, organization, campaign membership and the TLP limit applied before and still do. An API key limited to assets or campaigns that relied on this needs the findings permission added.
- Docs: none (the documented permissions now hold)
