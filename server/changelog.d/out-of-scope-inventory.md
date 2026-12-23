### Behaviour change: the asset inventory leaves out-of-scope assets out

- The inventory, its counts and `GET /api/v1/assets` no longer show assets that are out of scope: excluded, retired, archived or not yours. The page says how many are hidden and why ("Out of scope hidden: 104 not scanned, 15 archived") with Show, and a search says how many of its matches are out of scope.
- API: `out_of_scope=exclude|only|include` on `/assets` and `/assets/stats`, `exclude` by default. **Send `out_of_scope=include` for the old result.** Clients that poll by `updated_at_gte` must send it too: coming back does not change `updated_at`, so a default poll misses an asset that was added while it was out of scope. Asking for assets by `id`, or for `status=archived`, still returns them.
- The findings list gives the same split. A shown asset or finding says why it is out of scope.
- API: a list with `out_of_scope=only` carries `out_of_scope_reasons`, the count per reason; `out_of_scope_kind` is on an asset and on a finding's asset.
- The query language leaves them out of `assets` queries unless the query names `out_of_scope`.
- Docs: server/docs/architecture/out-of-scope.md
