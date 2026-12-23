# Ticket routing

Which tracker site, project and issue type receive a finding's issue: one
ordered table per organization, across all of its Jira integrations
([RFC-160](../rfcs/RFC-160-ticket-routing.md)). Routes decide **where**; the
[create policy](ticket-create-policy.md) of the destination integration decides
**whether** an automatic create happens; the
[outbound gate](ticketing-integration.md#outbound-gate) decides what may leave;
[mapping profiles](ticket-field-mapping.md) decide what the issue contains.

Shipped: the table, its API, a finding's route and its test, destination
checks on save, and its use on every finding create path (a person's Create
ticket, a workflow's `create_ticket`, the hold release job). Planned
(RFC-160 §3): automatic creation per route, "Sync to Jira now" for existing
findings with a dry run and a resumable job, a periodic destination health
check (broken routes hold creates as `invalid_destination`), status-target
checks, task and epic routes, the console editor, preview counts, grouping.

## A route

| Field | Meaning |
|---|---|
| `name`, `enabled` | shown in the editor; a disabled route is skipped |
| `kind` | `finding` (task and epic planned) |
| `conditions` | see below; an empty object matches every finding (the "otherwise" row) |
| `destination` | `integration_id`, `project_key`, optional `issue_type` and `issue_type_id` (the type's id in that project, sent instead of the name; else the integration's issue type of the kind) |
| `mode` | `suggest`: the destination of a create that names none. `never`: never sent automatically; a person must choose the destination |
| `restrict` | a matching finding may only go to this destination |

Conditions (values within a field OR'd, fields AND'd, case-insensitive):

| Field | Matches |
|---|---|
| `severity` | `critical` … `info`, `none` |
| `priority_class` | `P0` … `P3` |
| `kev` | `true`: only KEV findings; `false`: only others; absent: any |
| `source` | finding source (`sast`, `sca`, `secret`, `iac`, `cspm`, `easm`, `dast`, `pentest`, …) |
| `finding_type` | `vulnerability`, `secret`, `misconfiguration`, `compliance`, … |
| `tool` | the tool that reported it |
| `cwe` | `CWE-79`, … (any of the finding's) |
| `tag` | any of the finding's tags |
| `asset_scope`, `asset_criticality`, `asset_type` | the finding's asset |
| `asset_id` | the asset itself (a repository, a host) |
| `asset_group_id` | an asset group the asset belongs to |
| `owner_group_id` | a team that owns the asset |

Asset facts are read in one tenant-scoped query (`AssetFacts`: type, scope,
criticality, group ids from `asset_group_members` joined on the tenant's
`asset_groups`, owner team ids from `asset_owners` joined on the tenant's
`groups`), only when an enabled route has an asset condition. A finding
without an asset never matches an asset condition.

Limits: 200 routes, 100 values per field, 200 characters per value.

## Resolution

```mermaid
flowchart TD
  C["finding create: person, workflow, release job"] --> E["outbound gate"]
  E --> S{"table saved?"}
  S -- no --> L["integration's own routing, then its default project (unchanged)"]
  S -- yes --> M{"first enabled route of the kind that matches"}
  M -- none --> D["default integration's default project"]
  M -- never --> N{"automatic, or no project named?"}
  N -- yes --> R1["refused (never route)"]
  N -- no --> K["the person's choice"]
  M -- "integration deleted" --> R2["refused (never a fallback)"]
  M -- restrict --> X{"request names another integration or project?"}
  X -- yes --> R3["refused"]
  X -- no --> U
  M -- suggest --> U["names neither, or only the route's project: route's integration, project, type<br/>names the route's integration only: route's project<br/>else: what it named"]
```

The policy gate (`PolicyGate.target`) applies the route **first**, so the
policy, daily cap, hold and per-finding lock are those of the destination
integration; the create itself does not read the table again.

Linking an existing issue accepts the projects the routes send to on that
integration, as well as the default project, the integration's own routing
and its mapping profiles.

## Before the first save

No table is converted at upgrade. Until an organization saves one
(`ticket_route_sets` has no row), the per-integration `config.ticketing`
routing and default project apply exactly as before. `GET` returns those rules
as the starting table with `imported: true`, the default integration's first;
a rule with an `asset_group` condition comes in disabled (that condition was
never filled, so the rule never matched). Saving makes the table the
organization's; from then on the integrations' own `routing` is not read for
creates (it stays stored, untouched).

## API

| Route | Gate | Notes |
|---|---|---|
| `GET /api/v1/integrations/ticket-routes` | `integrations:read` | the table with `revision` (0: never saved) and `imported` |
| `PUT /api/v1/integrations/ticket-routes` | `integrations:manage` + sensitive step-up (an API key is refused) | the whole table and the `revision` it was edited from; 409 when it changed; validated and checked against the tracker; audited |
| `GET /api/v1/findings/{id}/ticket-route` | `findings:read` + data scope | where the finding's issue would go, the matched route and position, the facts it was matched on, a refusal (`never`, `destination_removed`) |
| `POST /api/v1/findings/{id}/ticket-route/test` | `findings:read` + `integrations:manage` + data scope | the same with draft routes (validated, not stored) |

A create refused by a route answers 400 with the reason (the create-ticket
endpoint) or fails the workflow step.

## Save checks

Every non-`never` destination must be a **connected Jira integration of the
organization** (provider and tenant checked, and the database's composite
foreign key `(tenant_id, integration_id)`); its project must exist and be
visible to the integration's credentials; the issue type (the route's by id
or name, else the integration's finding type for that project) must exist in
that project and not be a sub-task type, and each of its required fields
without a default must be filled by the built-in create or a published
finding mapping profile of that project and type (the same check the
integration's issue type choice uses). Each distinct destination is asked
once, with the integration's own credentials; Jira not answering refuses the
save. The checks name the route by position and say what to do.

## Security

- **Tenant isolation:** `tenant_id` on every query; the integration foreign key
  is composite, so a route can never point at another tenant's integration;
  the facts query joins groups and owners on the asset's tenant.
- **Fail closed:** an unreadable table, unreadable asset facts, or a matched
  route whose integration was deleted refuses the create. A deleted integration
  leaves its routes with no integration (`ON DELETE SET NULL (integration_id)`),
  so findings they match never slide to the next route.
- **Restricted scope:** `restrict` keeps a person's or a workflow's explicit
  destination from sending, for example, payment-card findings anywhere else.
- **Egress:** routing runs after the outbound gate and cannot widen it.
- **Authorization:** see the API table; the finding routes sit behind the
  finding data-scope guard (404 out of scope or of another tenant).
- **Audit:** `ticket_routes.updated`, medium, with the whole table before and
  after (configuration only, no finding data).
- **Concurrency:** saves carry the revision they were edited from.

## Key files

```
pkg/domain/ticketroute/route.go                     route, conditions, evaluator, validation
internal/infra/postgres/ticket_route_repository.go  table, revision, asset facts
internal/app/jira/routes.go                         applyRoute (create path), RouteService (table, import, explain)
internal/app/jira/create_policy.go                  PolicyGate.target applies the route before the policy
internal/infra/jira/route_destination.go            save check against Jira
internal/infra/http/handler/ticket_route_handler.go API
migrations/20261130100116_ticket_routes.up.sql      ticket_route_sets, ticket_routes
```
