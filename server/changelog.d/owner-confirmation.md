### Added: owners of key assets are asked now and then to confirm they still own them

- A daily job asks the owners of crown jewels and critical public assets, in the app, to confirm ownership: once, then again after 180 days (30 to 730, set under Settings > Asset lifecycle > Owner confirmation, on by default). It never blocks anything and never removes an owner. A notice lists asset names only, never findings; a reminder follows once after 14 days. Group owners are not asked in this version.
- New settings route `GET` and `PUT /api/v1/tenants/{tenant}/settings/owner-confirmation` (owner or administrator, audited as `tenant.owner_confirmation_updated`).
- **Upgrade note:** migration `20261220202247_asset_owner_confirmations` adds two empty tables; no API stop, no change to existing data. The job fills them after deploy, at most 5000 assets per organization per day.
- Docs: server/docs/architecture/owner-confirmation.md
