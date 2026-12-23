### Added: an asset's out-of-scope state is stored, with its findings and exposures

- An asset matched by an exclusion in effect (any kind, temporary ones included), marked not the organization's own, or archived now carries that state, and its findings and exposures copy it. Nothing is deleted, no finding status changes, and the state is cleared when the asset is in scope again. Lists, figures and SLA deadlines do not use it yet. Neither change moves the "updated" date of the asset, its findings or its exposures.
- Each asset that goes out of scope or comes back writes one audit entry (`asset.out_of_scope`, `asset.back_in_scope`) with its cause and the number of open findings concerned.
- **Upgrade note:** migration `asset_out_of_scope_flag` adds columns and a trigger and takes only short locks; `findings_rollup_index_scope` rebuilds one index of findings without blocking writes. The first passes after the upgrade set the state on what is already out of scope, in small batches in the background. `SCOPE_HIDE_OUT_OF_SCOPE=false` keeps the state off for the whole installation, or clears it.
- Docs: server/docs/architecture/out-of-scope.md
