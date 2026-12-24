### Behaviour change: findings on out-of-scope assets are left out of the findings views

- The findings list, its counts, groups, quick views, CVE views, export and bulk actions leave out findings whose asset is out of scope ("not ours" or "retired" exclusions, temporary ones included, an ownership decision or an archived asset; "do not scan" hides nothing). Nothing is deleted: the page says "Out of scope hidden (N)" and Show brings them back, dimmed and marked; opening such a finding by its link still works and says so.
- API: `out_of_scope=exclude|only|include` on the findings endpoints, `exclude` being the default, and `asset_out_of_scope` on a finding. A client that must see everything sends `out_of_scope=include`.
- **Clients that poll for changes (`updated_at_gte`, or `updated_after` in the MCP tool `list_findings`) must send `out_of_scope=include`.** A default poll misses a finding that arrived while its asset was out of scope, also after the asset is back, because coming back does not change `updated_at`. The MCP tool takes `out_of_scope` and marks such findings `asset_out_of_scope`.
- While a scope change is still being applied, the findings list and the Scope page say so and refresh when it is done (`GET /api/v1/scope/effects`).
- The Fixed state no longer includes findings that went away without a fix, for example because the asset left the scope. They are in Closed and All.
- Docs: server/docs/architecture/out-of-scope.md
