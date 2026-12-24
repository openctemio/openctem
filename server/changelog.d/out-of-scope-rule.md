### Behaviour change: "do not scan" no longer counts as out of sight

- Only an asset that is not the organization's, retired or archived hides its findings. An asset that must not be scanned keeps them in every list and count, with the label "Do not scan" on the row and on the finding's page. Deadlines run, and findings are assigned, announced, reported and ticketed as usual.
- An asset with several reasons is hidden when any of them hides: an archived asset with a "do not scan" exclusion stays hidden.
- Nothing scans an out-of-scope asset, so a scan that only mentions it never closes its findings for not seeing them.
- API: `asset.out_of_scope_kind` on a finding says why its asset is out of scope (`not_ours`, `retired`, `archived`, `do_not_scan`); `asset_out_of_scope` is true only when the finding is hidden. The audit entry `asset.out_of_scope` has `hidden`.
- Fixed: the state of scope changes (`scope_effect_state`, `GET /api/v1/scope/effects`) recorded only passes that somebody had asked for. Every pass is recorded now, and after an upgrade the pages say "being applied" until the first pass has finished.
- **Upgrade note:** migration `out_of_scope_hides` adds one function, asks it in two trigger functions and one trigger, and marks the state of every organization as not yet applied; it changes no finding, exposure or asset. The first passes after the upgrade bring back what "do not scan" had hidden, in small batches.
- **Known limit of this version:** exposures still count these: the exposure lists and their counts, the attack surface page's open exposures, top risks and changes, and the exposure count of daily risk snapshots include exposures of assets that are not yours, retired or archived. Approval requests for hidden findings stay in their queue and can expire, and deadlines of hidden findings keep running and can send notices. The next version changes all three.
- Docs: server/docs/architecture/out-of-scope.md
