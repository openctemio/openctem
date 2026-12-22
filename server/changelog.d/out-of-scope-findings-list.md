### Behaviour change: findings on out-of-scope assets are left out of the findings views

- The findings list, its counts, groups, quick views, CVE views, export and bulk actions leave out findings whose asset is out of scope (an exclusion of any kind, an ownership decision or an archived asset). Nothing is deleted: the page says "Out of scope hidden (N)" and Show brings them back, dimmed and marked; opening such a finding by its link still works and says so.
- API: `out_of_scope=exclude|only|include` on the findings endpoints, `exclude` being the default, and `asset_out_of_scope` on a finding. A client that must see everything sends `out_of_scope=include`.
- While a scope change is still being applied, the findings list and the Scope page say so and refresh when it is done (`GET /api/v1/scope/effects`).
- The Fixed state no longer includes findings that went away without a fix, for example because the asset left the scope. They are in Closed and All.
- Docs: server/docs/architecture/out-of-scope.md
