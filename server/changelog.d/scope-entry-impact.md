### Added: The scope entry preview says how many known assets a new entry brings into scope

- `POST /api/v1/scope/targets/preview` answers `assets_entering` next to `would_confirm`: the known assets the caller may see that the entry, once in effect, would bring into scope. Assets another entry already covers, excluded and internal assets do not count. The field is absent when the count does not finish in time.
- The count is the same one the bulk change preview uses, so the add preview, the bulk preview and the asset list's scope status agree.
- The preview now shares the scope check rate limit (30 a minute per member by default).
- The count reads each exclusion once instead of once per asset and skips query compilation, so the bulk change preview is faster too (a wildcard over 20,000 assets: about 1 s instead of past the 5 s bound).
- Docs: server/docs/rfcs/RFC-054-scope-model.md (feedback on a new entry)
