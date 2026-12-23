### Behaviour change: the asset inventory leaves out-of-scope assets out

- The inventory, its counts and `GET /api/v1/assets` no longer show assets that are out of scope: excluded, retired, archived or not yours. The page says "Out of scope hidden (N)" with Show, and a search says how many of its matches are out of scope.
- API: `out_of_scope=exclude|only|include` on `/assets` and `/assets/stats`, `exclude` by default. **Send `out_of_scope=include` for the old result.** Clients that poll by `updated_at_gte` must send it too: coming back does not change `updated_at`, so a default poll misses an asset that was added while it was out of scope. Asking for assets by `id`, or for `status=archived`, still returns them.
- The query language leaves them out of `assets` queries unless the query names `out_of_scope`.
- Docs: server/docs/architecture/out-of-scope.md
