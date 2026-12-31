# Ticket field and status mapping

Design: [RFC-097](../rfcs/RFC-097-ticket-field-mapping.md). Related: [ticketing integration](ticketing-integration.md).

## Where things live

| Layer | Path | Role |
|---|---|---|
| Domain | `pkg/domain/ticketmap/` | spec, attribute catalog, template language, validation, drift, rendering, workflow paths, inbound intents and decisions, presets, import/export, diff |
| Preview access | `internal/server/ticket_mapping_wiring.go` | a preview shows a finding by its data scope and pentest campaign; a task shows and counts only the findings the caller may open, and is not found with none |
| Application | `internal/app/ticketmap/` | profiles and versions, live metadata, preview, simulator, copy, suggest; object values (`values.go`) |
| Tracker | `internal/infra/jira/metadata.go`, `mapping_tracker.go` | create metadata, project statuses, resolutions, workflow transitions, issue snapshot; per-integration client |
| Storage | `internal/infra/postgres/ticket_mapping_repository.go` | `ticket_mapping_profiles`, `ticket_mapping_versions` |
| HTTP | `internal/infra/http/handler/ticket_mapping_handler.go`, routes in `routes/misc.go` | API under `/api/v1/integrations/ticket-mappings` |

## Flow

Authoring (all routes under `/api/v1/integrations/ticket-mappings`, reads
`integrations:read`, changes `integrations:manage`; publish, delete and dry run
also need step-up):

A create needs `integration_id` (a Jira integration of the organization),
`object_kind` (`finding` or `task`), `project_key` and `issue_type_id` (the id
from the integration's issue types; `project_id`, `issue_type` and `name` are
optional). A wrong field answers 400 `TICKET_MAPPING_INVALID_FIELD` with
`details.params.field` and a sentence saying why; an integration that is not a
connected Jira site answers 409 `TICKET_MAPPING_TRACKER_NOT_CONNECTED` (test
its connection first).

```mermaid
stateDiagram-v2
  [*] --> Draft: POST (preset) creates draft v1
  Draft --> Draft: PUT draft, import, copy, suggest
  Draft --> Draft: verify against live Jira metadata
  Draft --> Published: publish (no errors, re-verification when the organization requires it), snapshot kept
  Published --> Draft: next draft
  Published --> Published: rollback to an earlier version
  Published --> Drifted: drift check, snapshot differs from Jira now
  Drifted --> Draft: fix the mapping
```

Runtime (findings and tasks):

```mermaid
sequenceDiagram
  autonumber
  participant S as jira.SyncService
  participant P as ticketmap.Service (ProfileSource)
  participant J as Jira
  S->>P: RenderFindingCreate(integration, project, issue type)
  P->>P: object values, tier filter, template, redact, encode
  P-->>S: fields, or no profile (built-in fields), or dry run (log, built-in)
  S->>J: POST /rest/api/2/issue with the rendered fields
  Note over S,J: status push
  S->>P: FindingStatusTarget(state)
  S->>J: current status and available transitions
  S->>S: runStatusPath: shortest path of the published workflow
  S->>J: each transition with required screen values, resolution last
  Note over S,J: inbound
  J->>S: status (and resolution) of the delivery
  S->>P: profile of the issue's own type and kind
  P-->>S: intent: in progress, reopen, fix claim, request accept or FP, suggest duplicate
```

## Fitting a draft to the create screen

A preset names common fields; a project's create screen may lack some and
require others. `ticketmap.FitToProject` (`pkg/domain/ticketmap/fit.go`) fits a
spec to the live metadata:

- A row whose target field is not on the create screen is left out, with an
  info issue `row_left_out` (params `field`, `issue_type`, `project`), so a
  fresh draft never starts with `unknown_field` errors from the preset.
- Each required field without a default and without an outbound row gets the
  row `SuggestRows` proposes for it, marked `suggested: true`. The marker
  changes nothing in what is sent; the editor shows a "Suggested" badge until
  the admin accepts or edits the row. Every suggested row still goes through
  `Validate`, which adds an info `suggested_row` (params `name`, `attr`).
- `SuggestRows` matches field names after normalization (lower case, no
  diacritics, the Vietnamese letter d-with-stroke folded to `d`) against
  English words and their Vietnamese console equivalents (the word lists in
  `server/pkg/domain/ticketmap/fit.go`): severity, priority (option fields
  from the severity), location / path / url, source, tool / scanner, asset /
  system / affected / application, due / deadline, assignee / owner, CVSS,
  EPSS, CVE, CWE. A hint applies
  only to a field shape its attribute fits (text, number, date, user, labels,
  option) and only to catalog attributes (`LookupAttr`): nothing is invented.
  There is no environment attribute, so an environment field stays
  `required_unmapped`.
- For an option field the value map is built by matching option names to the
  enum values (severity levels: critical / highest, high, medium, low, info /
  lowest, each with its Vietnamese name; finding sources by technique name).
  The longest matching phrase wins (the Vietnamese for "very high" is
  critical, not high). An
  option field none of whose options match gets no suggestion. Unmatched values
  go to the default (the option of the nearest level, or an "Other" option, in
  English or Vietnamese), and `Validate` warns `value_map_default` (params `name`, `values`,
  `value`) for a suggested row.

Where it runs: `CreateProfile` from a preset (when the metadata can be read;
the first version's note lists the rows left out), and `POST
/{mapping_id}/suggest`, which takes the editor's unsaved spec (optional body
`{spec}`, else the stored draft) and returns `{rows, spec, notes}` without
saving. The editor's "Reload from Jira" applies the fitted `spec` as unsaved
changes. In the problems list, `unknown_field` (and drift's `field_removed`)
offers "Remove this row"; `required_unmapped` (and `new_required_field`)
offers "Map this field", which adds the suggestion for that field or asks for
the source attribute. Authorization is unchanged: suggest stays
`integrations:read` and saves nothing; the profile is read tenant-scoped.

## Invariants

- One profile per (tenant, integration, object kind, project, issue type); one open draft and one published
  version per profile (partial unique indexes).
- Reading a profile whose published or draft version row is missing still returns the profile: the missing
  numbers are listed in `missing_versions` and that version is left out. Saving a draft writes the draft row again.
- Inbound capability is a property of the attribute in code; the stored spec cannot widen it.
- Redaction and encoding run on every rendered value and cannot be disabled by a profile.
- An unreachable target status or a missing required transition value is an error, never a guessed status.
- A tracker never closes a finding: intents are claims and requests.

## Engine (outbound, findings)

- `SyncService.CreateTicketFromFinding` asks `ProfileSource.RenderFindingCreate` (the mapping service) for the
  published profile of the destination (the client's own integration, project, issue type). With one, the issue
  is created from the rendered fields (`CreateIssueFields`, issue type by id); in dry run the profile's fields are
  logged and the built-in fields are sent. The issue type is matched by id (preferred) or name; when the caller
  names no type and the project has more than one published profile of the kind, none is chosen and the built-in
  mapping applies, rather than the first profile in list order.
- `SyncFindingStatusToTicket` asks `FindingStatusTarget` first. A published profile for the issue's project is
  its own opt-in: the state's target status is reached by `runStatusPath` (`internal/app/jira/profile_engine.go`):
  read the current status and the transitions available now, follow the shortest path of the published workflow
  (or only a direct transition when the site exposes no workflow), fill required screen fields (the resolution on
  the final step), comment on the final step. A path that does not exist is an error, never a guess.
- Tracker 4xx (`PermanentError`) and impossible paths (`pathError`) report `Permanent()`: the durable-job
  runner (`internal/infra/controller/durable_jobs.go`) buries the status-sync job without a retry. A 429
  surfaces as `RateLimitedError` with the `Retry-After` value, but the runner ignores it and retries on its own
  backoff (30 s doubling to 1 h, 8 attempts).
