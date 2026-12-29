# One dashboard, open in two places

- Status: Building
- Design: [dashboards.md](../architecture/dashboards.md)

## Problem

A dashboard is saved whole. With the editor open in two tabs, or an organization
dashboard open by two people, the later save replaced the earlier one and nobody
was told. It is solved when no saved change disappears unless the person who
replaces it saw it.

## Requirements

- **R1.** A save names the version it started from. When the stored dashboard has
  another one, nothing is stored and the answer says so.
- **R2.** The person is told, and chooses: load the newer version, save their own
  as a new dashboard, or go on editing. Their changes stay until they choose.
- **R3.** A new default, refresh schedule, order or audience never refuses a save.
- **R4.** Sending the same save twice is not a conflict, however the database writes its values.
- **R5.** A caller that names no version works as before.

## Acceptance scenarios

1. **Two tabs** (R1, R2)
   - Given one dashboard open for editing in two tabs
   - When the first saves an added widget and the second saves a removed one
   - Then the added widget stays, and the second tab asks what to do
2. **Keep mine** (R2)
   - When the second tab saves its version as a new dashboard
   - Then both dashboards exist, and the new one opens
3. **The default changes while editing** (R3)
   - Then the save is stored
4. **At the same moment** (R1)
   - Given two saves from one version that arrive together
   - Then one is stored and one is refused
5. **Another person's or another organization's dashboard** (R1)
   - Then it is not found, before anything is compared

## Permissions and isolation

- Who may do it: unchanged (the owner; `dashboards:org:manage`).
- Someone else, or another organization: 404 before the versions are compared.
- Audit: a refused save changes nothing and writes nothing.

## Data

- Migration: none. The version is computed from the stored name, description,
  columns and layout, and compared on the locked row.

## Interface

- `revision` on every dashboard the API returns.
- `PUT /me/dashboards/{id}` and `PUT /organization/dashboards/{id}`:
  `expected_revision` (optional). 409 `DASHBOARD_CHANGED`.

## Out of scope

- Merging two layouts.

## Open questions

| Question | Answer |
|---|---|
| Compare `updated_at`? | No. A new default or schedule moves it, so a person would be refused because of their own click. |

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5, isolation | `internal/infra/http/routes` `TestDashboardTwoEditors_DB` |
| R1, R3 | `pkg/domain/dashboard` `TestRevision` |
| R2 | web `dashboard-editor.test.tsx`, `dashboards/__tests__/details-form.test.tsx` |
