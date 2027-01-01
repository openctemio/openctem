# Scoping overview and cycle attacker profiles

**Status: SHIPPED.** Proposal: the scoping information-architecture proposal (archived ui repository) (sections 5.2
and 5.3, decision D9).

The Scoping overview (`/scoping` in the UI) shows one next step, one figure
per Scoping page (each opens its page) and, folded behind "Checklist", the
readiness rows for auditors. It reads one endpoint.

The next step comes from fixed, ranked rules in the console
(`web/src/features/scoping/readiness.ts`, `nextStep`); the first that applies
wins, a rule about a module that is off is skipped, and nothing here blocks a
scan:

1. no scope entry in effect: "Add what you own" (Scope);
2. no crown jewel: "Mark what matters most" (Crown jewels);
3. no active cycle: open the planned or reviewed cycle, else "Start a cycle"
   (`/cycles?new=1` opens the create dialog);
4. services without linked assets: "Link assets to N services";
5. crown jewels without a threat model: "Check threats for N crown jewels";
6. crown jewels without an owner: "Give N crown jewels an owner";
7. otherwise "Scoping is set up", with the cycle as the link.

A step the reader may not do is not offered (rule 1 needs
`attack_surface:scope:write`, 2 and 5 `assets:write`, 3
`ctem:cycles:write`, 4 `ctem:business_services:write`, 6
`team:groups:write`). For a reader limited to part of the organization
(`scoped: true`) rule 2 never applies, because no crown jewel in their part
does not mean the organization has none, and their figures read "in your
part". When the reader is limited, or a rule was passed over, rule 7 reads
"Nothing needs you".

| Where | What |
|---|---|
| `pkg/domain/scoping/summary.go` | `Summary` read model and its JSON contract |
| `internal/infra/postgres/scoping_summary_repository.go` | The single aggregate query and the written definitions |
| `internal/infra/http/handler/scoping_handler.go` | `GET /api/v1/scoping/summary` |
| `internal/infra/http/handler/ctem_cycle_handler.go` | `ListProfiles`, `UnlinkProfile` |
| `internal/infra/postgres/ctem_cycle_repository.go` | Their SQL; the link table has no `tenant_id`, so each statement joins the cycle on the tenant |
| `internal/infra/http/handler/scoping_db_test.go` | Fixtures with known answers, cross-tenant checks |

## `GET /api/v1/scoping/summary`

Permission `assets:read`. No module gate: like the Program Health scorecards it
only counts what the tenant's registers already hold, and a disabled module
shows up as zeros rather than as an error.

For a member limited to scope rows, the asset, crown jewel, business service
and business unit figures count only what they may see, and the response says
`"scoped": true`. The boundary, attacker profile, threat model total and cycle
figures (including `active_cycle.scope_assets`) count the organization.
`GET /api/v1/scope/stats` carries the same `scoped` field for its inventory
and coverage figures. A screen that shows a scoped figure labels it "in your
part" and never shows it as the organization's.

One SQL statement (scalar subqueries over CTEs); no per-row calls.

```json
{
  "scoped": false,
  "active_cycle": {
    "id": "7aa859d2-...", "name": "Q3 external", "status": "active",
    "start_date": "2026-10-01T00:00:00Z", "end_date": "2026-12-31T00:00:00Z",
    "objectives": 3, "success_criteria": 2, "in_scope_services": 2,
    "exclusions": 1, "threat_scenarios": 0,
    "scope_assets": 2, "attacker_profiles": 1
  },
  "crown_jewels": { "total": 3, "with_owner": 2 },
  "business_services": { "total": 3, "with_assets": 2 },
  "business_units": { "total": 2 },
  "assets": { "total": 4, "in_business_unit": 1 },
  "boundary": { "targets": 2, "exclusions": 1 },
  "attacker_profiles": { "total": 2 },
  "threat_models": { "total": 3, "crown_jewels_covered": 1 },
  "cycles": { "total": 3 }
}
```

### Definitions

| Field | Definition |
|---|---|
| `active_cycle` | The tenant's `active` cycle; else the newest `review`; else the newest `planning` (newest = `created_at`). `null` when there is none. `status` says which. Dates are the cycle's `start_date`/`end_date` at midnight UTC, or `null`. |
| charter counts | Lengths of `objectives`, `success_criteria`, `in_scope_services`, `exclusions`, `threat_scenarios` in the charter JSONB. A key that is missing or not an array counts 0. |
| `active_cycle.scope_assets` | Rows in `ctem_cycle_scope_snapshots` for the cycle (0 until it is activated). |
| `active_cycle.attacker_profiles` | Rows in `ctem_cycle_attacker_profiles` for the cycle whose profile belongs to the tenant. |
| `assets.total` | Assets with `status <> 'archived'`. All counts below that mention assets use the same population. |
| `crown_jewels.total` | Those assets with the `assets.is_crown_jewel` column set. The column is the only crown-jewel store (migration 000778): `PATCH /assets/{id}/crown-jewel` writes it (assets:write, the asset in the caller's data scope, audited as `asset.crown_jewel_changed`), and `is_crown_jewel` is a reserved key that `properties` refuse. |
| `crown_jewels.with_owner` | Crown jewels with an `asset_owners` row that names a user who is a member of the tenant or a group of the tenant (the inventory's `has_owner` test; see [asset-ownership.md](asset-ownership.md)). |
| `business_services.with_assets` | Services with at least one `business_service_assets` row whose asset belongs to the tenant. |
| `assets.in_business_unit` | Assets that are members of one of the tenant's units: a `business_unit_assets` row, or membership of an asset group linked to the unit (`business_unit_members` view, see criticality-propagation.md). |
| `boundary` | Every `scope_targets` / `scope_exclusions` row, whatever its status (pending and rejected exclusions included): the `total_targets` / `total_exclusions` of `GET /scope/stats`. It counts the boundary as drawn, not what scans apply — only approved, active, unexpired exclusions are applied (see the scope exclusions section of `authorization-matrix.md`). |
| `attacker_profiles.total` | The tenant's profiles, built-in (`is_default`) ones included: what `GET /attacker-profiles` lists. |
| `threat_models.crown_jewels_covered` | Distinct crown jewels (as above) that a `crown_jewel`-scoped threat model points at through `scope_ref_id`. |
| `cycles.total` | All of the tenant's cycles, any status. |

## Cycle lifecycle writes

Every cycle write either succeeds or tells the caller; none is dropped.

| Write | Behaviour |
|---|---|
| Create, update | An end date before the start date is refused with 400. `description` (at most 2000 characters) is stored; an update that omits it keeps the stored one. A missing charter is stored as `{}` (never JSON null); the migration turned existing null charters into `{}`. |
| Activate | The status change, the `activated_at` stamp (first activation only) and the scope snapshot are one transaction. A failed snapshot rolls everything back: the cycle stays in planning and the caller gets a 500 that says so. A scope that holds no asset is refused with 409 `CYCLE_NO_ASSETS` and nothing is written. |
| Scope refinement notes | Written into the charter object (allowed in review and closed). |
| Close | The validation coverage check must run. When it cannot, the close is refused with 409 `COVERAGE_CHECK_FAILED`. The caller may retry with `{"override_coverage_check": true, "override_reason": "..."}` (10 to 1000 characters): the override is written to the audit log (`ctem_cycle.close_overridden`, high severity, with the reason) before the cycle closes, and refused with 503 when it cannot be recorded. An override never lifts a coverage SLO breach the organization enforces (`enforce_coverage_slo`): that stays a 400. |

Every successful write leaves one audit entry with the values before and
after: `ctem_cycle.created`, `updated`, `activated`, `review_started`,
`closed`, `scope_notes_updated`, `profiles_linked`, `profile_unlinked`. A
refused write leaves none. A record that fails is logged and does not undo the
write (the close override above is the exception).

Tenant isolation: every statement filters on the caller's `tenant_id`; another
organization's cycle answers as not found.

## Cycle figures

A cycle is limited to services when its charter's `in_scope_services` holds at
least one business service id; otherwise it covers the whole organization
(`scope_kind`: `services` or `organization`). The charter is fixed after
planning, so this is not inferred from a count.

Activation takes each asset once and leaves out archived and deleted assets.
`scope_assets` on a cycle is that count.

- A cycle activated with no assets (`no_assets`, possible for cycles activated
  before activation refused it) has no figures: its metrics return
  `scope_assets: 0` only, every criterion reads not measurable, and it is left
  out of the metric trend and the mean charter completion. Stored rows are kept.
- A cycle limited to services is measured on its own assets. The risk scores,
  risk reduction and scope drift exist only for the organization: they are
  listed in `organization_wide` and no success criterion is judged on them.

## Cycle attacker profiles

| Route | Permission | Result |
|---|---|---|
| `GET /api/v1/ctem-cycles/{id}/profiles` | `ctem:cycles:read` | `200 {"data": [AttackerProfile, ...]}`; each item is the shape of `GET /attacker-profiles/{id}`. Built-in profiles first, then by name. |
| `POST /api/v1/ctem-cycles/{id}/profiles` | `ctem:cycles:write` | `204`; body `{"profile_ids": [...]}`. Profiles of another tenant are ignored. |
| `DELETE /api/v1/ctem-cycles/{id}/profiles/{profileId}` | `ctem:cycles:write` | `204`, also when the profile was not linked. |

All three sit behind the `ctem_cycles` module gate and return 404 when the
cycle is not the caller tenant's (or the id is not a UUID).

**System profiles.** `attacker_profiles.tenant_id` is `NOT NULL`; there are no
global rows. The four built-in profiles are seeded per tenant with
`is_default = true` (migration 000147), so they are the tenant's own rows and
can be linked like any other. Rows under the internal `system` tenant are not
listed by `GET /attacker-profiles` and cannot be linked.

**Capability levels.** `POST` and `PUT /attacker-profiles` refuse (400) a
`capabilities.network_access` other than `external`, `internal` or `physical`,
and a `capabilities.credential_level` other than `none`, `user` or `admin`:
threat generation ranks these levels, and an unknown value would rank as the
weakest one without telling anyone. A missing or empty value is allowed. A
value a profile already holds (an older `dmz`) can be saved unchanged, so
editing such a profile never fails on a field nobody touched; no stored row is
rewritten.

## Business services: `asset_count`

`GET /api/v1/business-services` and `GET /{id}` (and the Create/Update
responses) carry `asset_count`: distinct tenant assets linked through
`business_service_assets`, computed as a correlated subquery in the same
query. The Business context page shows it so owners see services with no
assets.

Linking and unlinking are not audit-logged, matching the rest of the cycle
endpoints.
