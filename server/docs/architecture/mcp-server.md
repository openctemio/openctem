# MCP server (AI access to CTEM and pentest data)

> Shipped vs planned. Rationale: [RFC-016](../rfcs/RFC-016-mcp-server.md);
> authorization, organization policy and write tools:
> [RFC-062](../rfcs/RFC-062-mcp-authorization.md) and
> [mcp-authorization.md](./mcp-authorization.md).

OpenCTEM exposes a **Model Context Protocol** server so an AI client (a
desktop or IDE assistant, or any MCP host) can read an organization's CTEM
data and the pentest campaigns of the signed-in person, and draft report
sections from them. It reuses the tenant-scoped read services: no new data
path. Tools that change something run at once, in the person's name. They ask
the person to confirm the exact action in the web UI only where the organization
or the person switched asking on, and for deleting for good and widening the
scan scope ([ai-acts.md](../specs/ai-acts.md)). `propose_finding_status` and
`draft_pentest_finding` create a proposal that another person decides (a person's own false positive or accepted risk: see
[Deciding through a connection](mcp-authorization.md#deciding-through-a-connection)). None of
them runs with an API key.

## Endpoint

```
POST /api/v1/mcp
Authorization: Bearer octm_at_<token>   (OAuth, a person's connection)
Authorization: Bearer oct_<api-key>     (a tenant API key)
Content-Type: application/json
```

JSON-RPC 2.0. A single request/response per POST (`application/json`); no SSE.
Methods: `initialize`, `notifications/*` (acknowledged, no body), `ping`,
`tools/list`, `tools/call`, `prompts/list`, `prompts/get`. The server
speaks protocol revisions `2024-11-05`, `2025-06-18` and `2025-11-25`:
`initialize` answers the one the client asks for, the first for a client that
names none or an older one, the last for a newer one. A later request may name
its revision in `MCP-Protocol-Version`; one the server does not speak is `400`.
Tool annotations (below) are always sent, and clients that predate them ignore
them.

## Authentication (shipped)

Authenticated by an OAuth access token the platform issued to an MCP client
(`Bearer octm_at_…`, [mcp-authorization.md](./mcp-authorization.md)) or by a
tenant-scoped `oct_` API key (below) — never the browser JWT chain.

- `middleware.APIKeyAuth` resolves the key via
  `apikey.Service.AuthenticateWithPermissions` (peppered-hash lookup, legacy
  plain-hash fallback, `IsActive()` gate, active membership and account), then
  seeds tenant + optional user + permissions + `IsAdmin=false` into the request
  context. The permissions are the key's scopes narrowed to what its user holds
  now, so a demoted user's key loses the dropped scopes on the next call.
- The same authenticator instance also serves the REST API (read-only), so a
  key has one rate-limit budget across both. See [api-keys.md](./api-keys.md).
- Any failure → generic `401` (no key enumeration). Keys are never accepted in the
  query string. A JWT bearer is never treated as an API key.
- The `401` carries `WWW-Authenticate: Bearer resource_metadata=…` (OAuth
  discovery, [mcp-authorization.md](./mcp-authorization.md)), and a request
  from a browser page on a foreign `Origin` is `403` before authentication.

After that the person the key or the connection belongs to must be on the
[list of who can use AI](authorization-matrix.md#who-can-use-ai): otherwise every
call, `initialize` included, is `403 AI_ACCESS_REQUIRED`. The connection stays and
works again once they are. The key of a service account counts by the person who created the
account. The list applies with the module AI triage off too; the
Connect tab and the consent page tell a person who is not on it. A key without an owning user is always refused.

Mint a key with the existing JWT-gated CRUD: `POST /api/v1/api-keys` (returns the
plaintext `oct_…` once). Pentest tools need a key with an owning user.

## Tools (shipped)

Every tool requires a permission matched against the credential's scopes and
is listed only to credentials that hold it. Every tool carries annotations:
read tools `readOnlyHint: true, idempotentHint: true`, the write tool and the
two proposal tools both `false` (they file a request or save a draft, and a
second call does it again); all `openWorldHint: false`, and `destructiveHint: false`
except `change_with`, which can stand for a tool that deletes.

`tools/list` holds the tools of a normal day, at most 20. The others are in the
table too: `find_tools` brings them for a job described in English or Vietnamese,
and `read_with` (reads) or `change_with` (changes) runs them. A runner is replaced by
the named tool before any check, so permission, confirmation and audit entry are that
tool's own ([agent-tools.md](../specs/agent-tools.md)). `mcp_tool_words.go` says
which of the older tools are listed; a newer one says it in `mcpTool.Found`.

Vulnerabilities, threats, knowledge, figures, AI answers and leaked accounts have
their own page: [what the read tools send](mcp-tools/reads.md).

| Tool | Permission | Returns |
|---|---|---|
| `list_findings` | `findings:read` | the findings list (GET /findings) as the caller: `view` (a saved view, [read.md](mcp-tools/read.md)), `severity`, `status`, `state`, `turn` (who the finding waits for: `check`, `fix`, `approver`, `platform`), `reviewer` (`me`, `nobody` or a user id), `triaged_by` (`me` or a user id), `ai_checked` (an AI concluded something about the finding as it is now; each row says it in `ai_check`), `source`, `search`, `asset_id`, `cve`, `kev`, `min_epss`, `priority_class`, `sla_status`, `assignee` (`me` or a user id), `created_after/before`, `updated_after/before`, `out_of_scope` (`exclude` by default, `only`, `include`), `sort`, paged; parsed by the list's own parser (unknown values refused); `status_note`. For a connected application the page's default filters apply where nothing was set, and `left_out` counts the rest (not for keys, nor with `updated_after`). `total` stops at 10,000: `total_capped` and `total_note` say so, `left_out_capped` names the capped counts of `left_out`. `console_url` opens the Findings page with the same filter; a file is exported there ([R5d](../specs/agent-tools.md)) |
| `get_finding` (`finding_id`, `include`) | `findings:read` (part `task`: also `findings:remediation:read` and the remediation module) | one finding with its deadline, closing reason, scanner, last sighting, CWE, CVSS, `console_url`, `reviewer` and `triaged_by` (`me`, `somebody else` or `nobody`, never a name or an id; `list_findings` says them too), `triaged_at`, `triage_decision`, `sla_correction` (only after a [platform fault's deadline was put back](priority-explainability.md#deadlines-a-platform-fault-moved)), `target` (where it can be tested) and `target_protocol` (`unknown` when the scanner named none); the target is absent for a finding in code, for no single place on the network and for an address over 250 characters ([rules](../specs/verify-a-finding.md#the-target-field)); `include` adds `priority`, `moves`, `requests`, `retests`, `ticket`, `task`. `description`, `location`, `evidence`, `comments` and `history` come only when that is allowed ([details of a finding](#details-of-a-finding)). `left_out` names each part that did not come, with the reason |
| `list_saved_views` | `findings:read` | the person's saved views of the Findings page ([read.md](mcp-tools/read.md)) |
| `list_tasks` | `findings:remediation:read` (remediation module) | remediation tasks, soonest deadline first, paged: `assignee` (`me` by default with the caller's groups, or `all`), `state` (unfinished by default), `overdue`, `search`; `hidden_findings` counts what the caller may not see |
| `get_task` (`task_id`) | `findings:remediation:read` (remediation module; its findings also `findings:read`) | one task with its tickets and its findings, paged. Description and notes are named in `left_out` |
| `get_status` (`kind`, `id` or `ids`) | `findings:read` | what became of a decision request (`request`), of a confirmation of this connection (`confirmation`, with the result once the person confirmed) or of 1 to 50 re-checks (`retest` with `ids`: running, fixed, still there, could not check; [R8k](../specs/ai-acts.md)), with `poll_after_seconds` while there is something to wait for |
| `finding_stats` | `findings:read` | over the findings list's compiled filter. `open` is the [open block](dashboard-metrics.md#the-open-block) of the whole view of the caller, whatever the filter. Open findings only: `open_by_severity`, `kev_open`, `epss_high_open`, `sla_breached`. Every state, closed included: `total`, `by_severity_all_states` and `by_status` (each adds up to `total`). `resolved` is status resolved only. `info` is informational, severity `none` included. For a connected person a call with no filter counts what `list_findings` lists (the Findings page defaults: open, without informational findings and compliance checks); `left_out` counts the open ones of each and `say` states them |
| `list_active_cves` | `findings:read` | one row per CVE named on an open finding in scope, riskiest first (the vulnerabilities list read); `catalog_status` (`in catalog` / `not in catalog`), `open_kev_findings` per row and in total |
| `explain_finding_priority` (`finding_id`) | `findings:read` | priority explanation (KEV/EPSS/reachability) |
| `list_finding_transitions` (`finding_id`) | `findings:read` | the status moves this connection may make on the finding: allowed or not, how (direct, an approval request), the inputs it needs or the reason codes (`missing_permission`: the person lacks the right; `connection_lacks_right`, `organization_limits_ai`, `only_on_the_page`: the person has it and may use it at `console_url`); `status`, `finding_id` and `pending_request` (a request that waits for its decision; until then no other can be made) beside it |
| `check_scope` (`target`, `intensity`, `program_id`) | `attack_surface:scope:read` | whether the target may be tested at that intensity: `allowed`, `passive_only` or `refused` with reason codes ([RFC-062 §10b](../rfcs/RFC-062-mcp-authorization.md)) |
| `get_exposure_chains` | `attack_surface:paths:read` | shortest attack paths to KEV/crown-jewel assets; summary with directly exposed (length 0) and multi-hop counts, `relationship_note` when no asset relationships can build a longer path |
| `list_remediation_groups` | `findings:read` | solution families, most findings first, paged. Each says `in_task`, `with_ticket`, `not_confirmed`, up to five `owners` of its assets and a `suggested_split` by owner; `without_task` lists only groups with work that is in no task |
| `list_assets` | `assets:read` | assets, riskiest first (exposure/criticality/search), paged; `risk_score` 0..100 from open findings, `risk_scored_at` |
| `search_assets` | `assets:read` | the inventory list as the caller: free text, an IP or CIDR (assets inside it), a CVE (assets with an open finding of it), `type`, `exposure`, `criticality`, `internet_facing`, `monitoring_state`, `scope_status`, `owner_id`, `technology`, `has_findings`; riskiest first, paged, with `console_url` |
| `get_asset` (`asset_id` or exact `name`) | `assets:read` | the asset page: `sections` overview, findings (open by severity, top 10 by priority), coverage, ports, lineage, changes, owners, technologies; each section is its REST endpoint's own response, and a section the caller may not read carries only an error code |
| `compliance_posture` | `compliance:frameworks:read` | framework/control posture |
| `list_campaigns` | `pentest:campaigns:read` | the person's campaigns, newest first: role, phase, TLP, dates, counts, next action; `phase`, `role`, `search`, `include_archived` filters, paged |
| `my_work` (`since`, `changes_after`) | `findings:read` or `pentest:campaigns:read`; each part checks its own | what waits for the person: the Inbox counts (`waiting`), findings by deadline, open and decided requests, requests to decide, tasks, active pentest campaigns with the next action (paged). Requests to decide follow the person's `findings:approve`, which no connection carries: the application reads them, the person decides them on the page. `left` counts what nobody took further, each with the arguments that list it in `list_findings`; `left_not_counted` names a number that did not come in time or failed; both are kept 30 seconds for the person. `not_included` names parts the connection may not read, and its note which of them the person may read themselves; `cursor` goes back as `since`; `changes` are the person's findings on which something happened ([read.md](mcp-tools/read.md)) |
| `get_campaign` (`campaign_id`) | `pentest:campaigns:read` | campaign context: scope, rules of engagement, methodology, objectives, team (names and roles), TLP, phase |
| `list_campaign_findings` | `pentest:findings:read` | a campaign's findings with report fields; `severity`, `status`, `search` filters and `page`/`limit` paging |
| `get_pentest_finding` (`finding_id`) | `pentest:findings:read` | one pentest finding; evidence as counts only |
| `list_retests` | `pentest:retests:read` | a campaign's retests, newest first, paged |
| `list_finding_templates` | `pentest:templates:read` | the finding template library |
| `campaign_report_stats` | `pentest:campaigns:read` | working counts (drafts and findings under review included) |
| `add_finding_comment` (write) | `findings:comment` | an internal comment ([when it asks](../specs/ai-acts.md)), with `result`, `known_by`, `needs` and `new_evidence` also what the application concluded; a finding has one current conclusion and the answer says which one stands ([R27 to R31](../specs/ai-acts.md#what-an-ai-concluded)); the status does not change. `comments` carries up to 50 in one call, one for each finding, and is answered for each; a person who follows many of them gets one notice ([R12c](../specs/ai-acts.md)) |
| `report_fix` (write) | `findings:fix_apply` | says that 1 to 200 findings in progress are fixed (`finding_ids`, `note`, `commit`). Those that do not fit stay as they are and come back in `left_out` with `not_found`, `not_yours`, `not_in_progress` or `rule`; none fits: an error. Where the person is asked, the page shows both lists and what follows ([R8](../specs/ai-acts.md)); they stay open as `fix_applied` until the fix is checked. For the person's own findings, their group's and those on assets they own |
| `undo_change` (write) | `findings:status`, `findings:fix_apply`, `findings:assign` or `findings:severity`, and per finding the right that change needs | takes back up to 200 changes (`change_ids`) this connection made at once in the last 30 days, where nobody has changed the finding since ([R34 to R41](../specs/ai-acts.md)). Needs a connection with `mcp:write` or `mcp:findings.work`. Found with `find_tools`, not in the tool list |
| `update_findings` (write) | `findings:status`, or `findings:fix_apply` to start a fix of one's own; `findings:assign` for `assignee` | confirms findings as real, starts work on them, or says who works on them: up to 200 in one call, each with its own reason (`changes`: `finding_id`, `status`, `assignee`, `reason`; [R8d to R8i](../specs/ai-acts.md)). `assignee` is `me`, `none` or `asset_owner`, never a person by name; the answer does not say who has a finding. More than one needs `findings:bulk_update`; where the person is asked, they tick and confirm them on one page ([R8l](../specs/ai-acts.md)). The earlier shape for one finding (`finding_ids`, `status`, `reason`) still works. Needs a connection with `mcp:write` or `mcp:findings.work` |
| `request_retest` (write, found with `find_tools`) | `findings:verify` | asks for a re-check of 1 to 50 findings (`finding_ids`), as "Retest now" does; answers for each one whether a check started, and why not; a clean check can close the finding ([R8j](../specs/ai-acts.md)) |
| `save_tasks` (write, found with `find_tools`) | `findings:remediation:write` and `findings:read` | creates or changes up to 20 remediation tasks of at most 500 findings a call, through the task service of the REST routes; `preview`, `request_id`; findings left out are named ([spec](../specs/ai-save-tasks.md)) |
| `request_severity` (write, found with `find_tools`) | `findings:severity` | changes the severity of one finding (`finding_id`, `severity` or `restore`, `reason`). A raise applies; lowering applies only where the person may decide it alone, otherwise a second person decides on the finding's page and nothing has changed yet ([R8o](../specs/ai-acts.md)) |
| `mark_duplicate` (write, found with `find_tools`) | `findings:triage` | folds 1 to 50 findings into the finding each repeats (`pairs`: `finding_id`, `duplicate_of`, both on one asset). It always asks the person first, whatever they chose: the page shows both findings of each pair, grouped by the one that stays, and one press confirms the list. A merge cannot be undone. One pair that does not fit stops the call, and the answer names each with its reason; where the other finding is less severe it gives the pair the other way round, which keeps the more severe one ([R8p, R8q](../specs/ai-acts.md)) |
| `withdraw_request` (write) | `findings:write` or `findings:request` | withdraws a pending request of the person, wherever it was filed |
| `draft_pentest_finding` (proposal) | `pentest:findings:write` | a pentest finding saved as a draft in a campaign the person may add to; another campaign member confirms it ([RFC-062 §10a](../rfcs/RFC-062-mcp-authorization.md)) |
| `get_guide` (`name`, `kinds`, `file`) | none | the guides (the skills below), one whole guide, or one of the files it names; text built into the server, the same for every organization |
| `about_connection` | none | the organization's and the person's name, how the connection signed in, whose data it reads ([fields](#what-the-connection-sees)), the server version; no e-mail address, no ids, never another organization |
| `find_tools` | none | up to five tools for a job, best first, with their arguments and the runner; only tools this connection can run now. For a job that no tool does: `state` (`page_only` or `not_built`), `page` and `text`, the same for everybody ([R5a](../specs/agent-tools.md)) |
| `read_with`, `change_with` | those of the named tool | the answer of the named tool |
| `describe_agent` (`skills`, `version`) | none | a connected agent says which kinds of work it can do; it gives nothing until the person agrees ([spec](../specs/agent-work.md)). Connections a person made only, never an API key |
| `propose_finding_status` (proposal) | `findings:write` or `findings:request` | a false-positive or accepted-risk request in the person's name; the person's own decision is applied after their press where one person may decide ([Deciding through a connection](mcp-authorization.md#deciding-through-a-connection)); `evidence_first` for a false positive whose evidence this connection did not read ([agent-skills.md](../specs/agent-skills.md) R17 to R19); `already_so`, without a request, for a finding that already is a false positive ([RFC-062 §10a](../rfcs/RFC-062-mcp-authorization.md)) |

Tools that took `id` take `campaign_id` or `finding_id` like the others; `id`
is still accepted.

### Every REST route has a decision

`internal/infra/http/handler/testdata/agent_routes.txt` has one line for each
REST route: the tool that does the same, or the reason why there is none (the
file's head lists the reasons). `TestEveryRouteHasAnAIAgentDecision` fails for a
new route without a line, and for a line whose tool or route is gone. The list
grants nothing: rights are checked when a tool is called.

### Arguments

The arguments are a JSON object with exactly the names of the tool's input
schema, each at most once, in the same case. Anything else is
`invalid_argument` and the tool does not run: a filter left out silently would
answer more than was asked. The message names the argument and lists the ones
the tool takes, so an AI client corrects itself. Prompts refuse an argument
they do not have in the same way. No arguments, or `null`, is an empty object.

A call is at most 1 MB; a larger one is answered `413` (`REQUEST_TOO_LARGE`).

### Asset tools

`search_assets` and `get_asset` read the same services as the console's
inventory and asset page (`AssetService.ListAssets`, `GetAssetInCallerScope`,
`GetCoverage`, `GetResolvedPorts`, `GetLineage`, `ListAssetChanges`) with the
connection's request context, so the data-scope enforcer applies the
connection's scope and the private-program rule exactly as for the console;
an asset outside it is `not_found`. The sections are built by the REST
handlers' own response mappers (`toAssetResponse`, `toResolvedPortsResponse`,
`toLineageResponse`, `toChangePage`), so the tool and the page show the same
fields, redacted the same way. The findings section reads the findings list
as the same caller as `list_findings`. A name that matches several assets
returns them as candidates. Certificates, attack paths and
remediation tasks of an asset are not sections yet. `owners` names teams, never people, and a
connected application or key is never told who owns the asset, changed it or set a priority (`mcp_people.go`, [mcp-missing-facts.md](../specs/mcp-missing-facts.md)).

### Paging

Every generic list tool (`list_findings`, `list_active_cves`, `list_assets`,
`list_remediation_groups`) takes `page` (from 1) and `limit` (default 25, at
most 100) and returns `total`, `page`, `limit`, `has_more` and, when there is
one, `next_page`, the same shape as the pentest list tools. `page` ends at
100,000: a larger number is read as that.

### Polling for changes

A client that polls `list_findings` with `updated_after` (or `GET /findings` with `updated_at_gte`) must send
`out_of_scope=include`. By default findings hidden because their asset is out of scope (not the organization's, retired
or archived; not "do not scan") are left out, and neither hiding an asset nor bringing it back changes `updated_at`. **A
default poll therefore misses a finding that arrived while its asset was hidden, also after the asset is back.** With
`include` it is returned when it arrives, marked `asset_out_of_scope`. The change of scope itself is no update of the
finding; it is in the audit log (`asset.out_of_scope`, `asset.back_in_scope`).

`updated_at` says that the record was written, which is also what a scan does when it sees the finding again. It does not
say that anyone changed the finding: `last_change` of `GET /findings` does ([reviewer-and-fixer.md](../specs/reviewer-and-fixer.md), R21).

### Counts that agree

`finding_stats` and `list_active_cves` compile the findings list's filter as
the same caller (`filterCaller`: the key owner, never the administrator
bypass, on the owner's scope rows unless the connection may read all
organization data, `middleware.ReadsOnOwnScope`), the same decision the web
console's vulnerabilities page and every data-scope read make. A known
exploited finding has one definition, `vulnerability.KEVFindingSQL`: the
finding's `is_in_kev` flag, which the threat-intel refresh keeps in step with
the CISA KEV catalog. `finding_stats.kev_open`, the sum of
`open_kev_findings` over `list_active_cves` (its `open_kev_findings` total)
and the dashboard metric `intel.kev_open` (the findings filter `is_in_kev`)
therefore give one number. A CVE row is known exploited when the KEV catalog
lists it or a finding of it carries the flag; the vulnerability catalog's own
KEV date is not a third source.

`list_active_cves` groups the findings by the CVE they name, so a CVE that is
not in the vulnerability catalog still has its row (`catalog_status: "not in
catalog"`, an empty title, CVSS and EPSS from the findings). A finding's
status is its own: one finding is one CVE on one asset, so the same CVE can be
`false_positive` on one asset and `new` on another; the list counts the open
ones and its `status_note` says so.

A fix has one definition too, `vulnerability.FindingFixKnownSQL`: the
scanner listed fixed versions or said a fix is available
(`remediation.fix_available`), or the finding is in a remediation group (a
group key exists only for a concrete shared fix). `list_active_cves.has_fix`
and the package inventory read it, and each CVE row lists the titles of the
remediation groups its open findings are in (`remediations`), as
`list_remediation_groups` names them. The `remedy_available` column is not a
signal (it defaults to true).

Pentest findings of campaigns kept away from AI applications (TLP above the
organization's limit, or AI assistants off) are left out in SQL of every
compiled findings read an MCP tool makes (`FilterCaller.PentestAIAllowTLP`).

`list_assets.risk_score` is the stored asset risk score (0..100) from the
asset's open findings; an asset with no open finding scores 0, and
`risk_scored_at` says when it was computed. The tool lists the riskiest first.

### Scope notice

An MCP connection reads what its person may read
([mcp-authorization.md](mcp-authorization.md#data-reach)). An `oct_` key, and
a connection made before that rule, read only the assets their person's groups
and scope rules grant, so a person whose role reads everything in the console
can see few or no assets through them while findings assigned to them still
show. `list_assets`, `list_findings`, `finding_stats` and `list_active_cves`
then add one `scope_notice` line:

- a person who holds a full-data role, on a connection that may read assets:
  "You can see N of M assets; the rest are not assigned to a group you belong
  to." (M is the count they see in the console; a narrow sign-in connection is
  also told where to let it read everything they may read);
- anyone else whose scope covers no asset: "You can see 0 assets", never the
  organization's total;
- no notice when the connection reads all organization data, or the scope
  covers every asset.

### What the connection sees

These fields are for a program; `scope_notice` stays for the reader. They
stand beside `untrusted_data`, because the server wrote them. A field that is
missing means "unknown", never "everything".

| Field | Values | When |
|---|---|---|
| `sign_in` | `application`, `api_key`, `session` | always |
| `sign_in_flow` | `browser`, or `device` for a code the person typed in on another device | only for an application |
| `data_scope` | `all_organization`: the reads are not narrowed to groups; `own_groups`: only the assets that groups of the person or scope rules grant | left out when the role could not be read |
| `visible_assets` | how many assets the connection sees, counted as the caller; never the organization's total | only with `assets:read`, and when the count succeeded |

`data_scope` follows the rule of the reads. An application is
`all_organization` only when its person allowed that and still holds a
full-data role. An API key is always `own_groups`, also for an administrator.
A session is `all_organization` for an administrator or a full-data role.

`visible_assets` is a count at the moment of the call, not a promise that the
organization has no other assets. `visible_assets: 0` does not mean "no findings": findings assigned to the
person still show.

### Pentest tools

- **Membership, no administrator bypass.** Every pentest tool acts for the
  credential's person with `IsAdmin=false`: a tenant administrator who is not
  a member of a campaign reads nothing of it, and a key without a person is
  refused. Campaign-wide tools (`get_campaign`, `list_campaign_findings`,
  `list_retests`, `campaign_report_stats`, the campaign prompts) are for the
  team: a client gets `not_found` from them. A client reads a finding of
  their campaign published to them with `get_pentest_finding` (drafts,
  findings under review and findings decided before publishing do not exist
  for them, in SQL and again through the campaign gate in the handler).
- **Discovery.** `list_campaigns` and `my_work` list only the campaigns the
  person is a member of (a SQL membership filter, tenant-scoped; being a
  tenant administrator adds nothing), with `my_role`, the phase and its label
  (Planning, Testing, Reporting, Remediation, On hold, Canceled, Closed), and
  a `next_action` computed from the role, the phase and the counts. Counts
  are `published` (by severity: the findings published to the client, less
  false positives and duplicates), `open_published`
  and `awaiting_retest`; team roles also get `drafts`, `in_review`,
  `my_drafts` and `assigned_to_me`, a client never does
  (`unpublished_hidden: true`). `my_work` scans the active phases (planning,
  testing, reporting, remediation; at most 500 campaigns) and keeps those
  with work for the role: an observer never has any.
- **Rules of engagement.** `get_campaign` sends a whitelist: testing hours,
  allowed and restricted methods and data handling to every team member; the
  emergency contact, communication channel and escalation procedure to the
  campaign lead only. Other keys are dropped.
- **Paging and filters.** `list_campaign_findings` pushes `severity` (one or
  a list), `status` (one or a list of the pentest statuses) and `search`
  (title and description, ≤ 200 characters) into SQL before paging, so
  `total` is the filtered count. `page` starts at 1, `limit` is 1–50
  (default 25); the result carries `has_more` and `next_page`.
  `list_retests` pages the same way.
- **Evidence** is never returned: counts and a `has_poc` flag only; no PoC,
  request/response bodies or files.

### Work for a connected agent

A person can give findings to an AI agent they connected themselves
([spec](../specs/agent-work.md)). The agent is that person's own: nobody else
sees it or gives it work. The person agrees to each kind of work (`check`,
`fix_steps`) on the consent page or on the page of the connection; that sets
the scope `mcp:work.take`, and taking the last tick away removes it.

A piece of work is a row of `ai_runs` (`executor = external`) with one row of
`ai_run_handoffs`. The unique index on runs in flight and the queue lock of the
organization keep one agent at a time on a finding for each kind, the built-in
check included. The built-in check answers `AI_AGENT_ON_IT` meanwhile; automatic
triage waits as a mark. An AI analysis of the platform answers the same. Work of
an agent that was silent for an hour gives way to each of them.

A trigger on `mcp_oauth_grants` ends the work in the transaction that ends the
last live sign-in, whichever way that happens. `agent-work-sweep` runs every
minute for the rest: findings that were closed, deleted, left scope or became
pentest findings, people who left or lost the right to the finding,
`findings:read`, `ai:work:assign` or `ai:work:assign_own`, applications the policy switched off, and work whose agent
gave no sign for 7 days. It has no signed-in caller, so it asks the data scope
and the permissions for each person by name. Blocking an application for the
whole platform ends its work in the same transaction. The sweep writes
`ai_work.stopped` with the cause for every end no person made with "stop", tries
an entry that could not be written again the next minute, and tells the givers
whose work went to somebody else.

`describe_agent` and giving follow the AI triage module; reading and stopping
what was given stay possible when it is off.

Taking work and answering are planned, not yet shipped.

### TLP limit for AI applications

Sending campaign content to an AI application hands it to the model provider
behind that application, which a TLP:RED engagement typically does not allow.

- **Organization policy** `max_tlp` (Settings, Outside AI apps (MCP), Policy tab, organization
  policy; `GET/PUT /api/v1/mcp-access/settings`, `settings:write` and a
  recent sign-in to change; audited with the before/after values, high): the most restrictive TLP of a campaign AI applications may read,
  `clear`, `green`, `amber` (default), `amber_strict` or `red`.
- **Campaign switch** `ai_assistants_disabled` (campaign Engagement card; the
  campaign update, lead only; audited `campaign.ai_access_changed`, high): the
  lead keeps one campaign away from AI applications whatever its TLP. It can
  only narrow the organization policy, never widen it.
- **Enforcement.** After the membership check (a non-member still gets
  `not_found`), every pentest tool and prompt that would carry a restricted
  campaign's content refuses with `campaign_restricted` and says why (the
  campaign's TLP and the organization limit, or the lead's switch):
  `get_campaign`, `list_campaign_findings`, `get_pentest_finding`,
  `list_retests`, `campaign_report_stats`, the four prompts, the generic
  `get_finding` and `explain_finding_priority` on a pentest finding, and
  `add_finding_comment` (before the confirmation and again when it runs).
  `list_campaigns` and `my_work` leave restricted campaigns out in SQL and
  return `restricted_hidden` (a count, no names). The generic `list_findings`
  leaves their findings out in SQL, and so do `finding_stats` and
  `list_active_cves` (their counts agree with the list). A policy that cannot
  be read refuses (`internal_error`).

### Untrusted content

Text in tool results was written by people or imported from tested systems
(scanner output reflects the target's responses), so a finding title can try
to instruct the model. Every tool whose result carries free text returns it
under `untrusted_data`, next to a fixed `notice` that tells the model to treat
it as data, the same rule the prompts state in their DATA message; ids,
paging and the caller's role sit beside it. The tool descriptions and the
server `instructions` say so too. Such text can still mislead an AI into a
wrong change that the person has the right to make. The history names the
person and the application, and limits apply
([ai-acts.md](../specs/ai-acts.md#permissions-and-isolation)).

**Result guard.** One guard (`handler/mcp_guard.go`) runs on every tool result
and every prompt DATA message, so a new tool cannot forget it:

- hidden text is removed: bidirectional controls, zero-width characters,
  Unicode tag characters (invisible ASCII), invisible math operators and C0/C1
  controls (`safetext.Clean`), so the model reads what a person would read;
- secrets are redacted (`safetext.RedactSecrets`: cloud keys, tokens, JWTs,
  private key blocks, `password=` values, also behind a longer name such as
  `DB_PASSWORD=`), and the value of a field whose name says it holds one
  (`password`, `db_password`, `api_key`, `tokens`: `safetext.SecretField`) is
  redacted whatever it looks like, except a setting such as `required`;
- each string is capped by field kind (titles and names 240 characters,
  narrative fields such as descriptions, steps, impact and notes 16,000, all
  others 1,024); a cut field ends with `…`;
- one result or prompt message is capped at 256 KB; a larger one is the typed
  error `result_too_large`, asking for a smaller `limit` or a narrower filter.

`explain_finding_priority` (rule names and reasons are written by people in the
organization) is wrapped like every other tool that carries free text.

### Errors

A failed call is a normal result with `isError: true` and JSON text
`{"error": {"code", "message", "retryable"}}`; a failed `prompts/get` is a
JSON-RPC error whose message starts with the code. The message passes the
result guard too, since it can quote a name people wrote.

| Code | When |
|---|---|
| `unknown_tool` | no tool of that name; a tool result, `say` and `next` name the nearest tool this connection may call |
| `invalid_argument` | a missing or malformed argument, an unknown status or severity; the message names it |
| `not_found` | the item does not exist **or** the caller may not read it (one answer, so existence is never confirmed) |
| `forbidden` | the campaign role does not allow the action |
| `permission_denied` | the credential lacks the tool's permission (when only the scopes of an OAuth connection are missing, the first call gets an `insufficient_scope` challenge instead) |
| `module_disabled` | the organization has the tool's module off |
| `waiting` | the person has not answered yet, or the change is being made; `retryable: true`, with `poll_after_seconds` and `link` beside `error` |
| `refused`, `expired`, `different_arguments` | nothing was done: the person refused, did not answer in time, or the `confirmation_id` was given for other arguments |
| `not_confirmed` | a `confirmation_id` this connection does not have |
| `campaign_restricted` | the campaign is above the organization's TLP limit for AI applications, or its lead turned AI assistants off |
| `outcome_unknown` | a tool that changes data was cut off; `retryable: false`, read the current state first |
| `unavailable`, `internal_error` | a timeout or a server fault; `retryable: true`; no internal detail is returned (it is logged) |

An answer that is not all that was asked for says so in `say`, in the
platform's own words: a `limit` over the most one answer holds (100), a `page`
past the end of the list, a `since` of `my_work` older than 90 days (moved to
the oldest allowed) and the systems of `get_threat` beyond the 25 listed.

## Prompts (shipped)

`exec_summary` and `attack_narrative` (`campaign_id`, `pentest:campaigns:read`
and `pentest:findings:read`),
`finding_writeup` and `remediation_guidance` (`finding_id`,
`pentest:findings:read`). Each returns an instruction message and a separate
DATA message holding the context as fenced JSON, marked untrusted.

The two campaign prompts use the delivered report's selection
(`PentestService.ReportFindings`): published findings only, no drafts,
findings under review, false positives or duplicates, most severe first; the
statistics are counted from the same set, so the AI-drafted summary and the
report agree. `attack_narrative` carries at most 100 findings and says when it
cut.

## Skills for connected applications

Short instructions in the open Agent Skills format
([`internal/app/skillpack/files`](../../internal/app/skillpack/files/README.md)) show an application
how to use these tools together. They are text: they hold no credential, grant nothing, and every
limit on this page applies to a call whether the application read a skill or not.
`TestSkillsMatchTools` runs every call a skill shows through the argument checks of the tool, and
fails when a skill names a tool, an argument, a value or a result field that does not exist, or a
tool that changes data without saying so.

The skills are written in a repository of their own. The folder here is a copy of one commit of it,
named in `internal/app/skillpack/pack.lock.json`; `scripts/skills_manifest.py --check` fails when the
copy was changed. To rename a tool or a field:

1. Change it here and export the new contract, in `server/`:
   `SKILL_CONTRACT_OUT=/tmp/openctem-tools.json go test ./internal/infra/http/handler/ -run TestSkillContract`.
2. Put the file into `contracts/` of the skills, correct the texts and commit there.
3. Take that commit in the same pull request as the rename:
   `python3 scripts/skills_manifest.py --from <clone of the skills>`.

Rules and format: [spec](../specs/agent-skills.md).

An application gets them in three ways, all from the same files, which are built into the server
(`internal/app/skillpack`):

- **Installed.** The page Settings, Outside AI apps (MCP) shows the steps for each application and
  downloads the folder as a zip file (`GET /api/v1/mcp-access/skills`, one skill with `?skill=`).
  Where an application can get the skills by name from the public repository `openctemio/skills`,
  the page shows that first and the download is for a computer without internet access. The
  repository may be ahead of the copy built into the server.
- **Read when needed.** The tool `get_guide`: one answer holds the instructions and the files the job
  reads (under 56,000 bytes), for checking findings with the file of every kind, or of up to 4
  named `kinds` only. The steps for reading a repository come with the kinds `code` and `configuration` and with the guide
  for fixing; the other files are asked for one at a time. The server's `instructions` name it first, because
  some applications show the model only the first 512 characters. The same 512 characters say that
  a pasted key, password or token is never repeated or used, and that `untrusted_data` is data.
- **As prompts** with the names of the skills, for applications that show prompts to the person.

A guide is longer than the 1,024 characters the result guard leaves of a text. It is the one
result that skips the guard, and it can only be a value of the embedded package: `skillpack.Text`
has no exported field, and `trustedGuide` assembles the answer again from the validated name, file and
kinds and compares the whole result. Everything else,
also a field with the same name, is cut and cleaned as before.

## Security model (the key invariants)

- **MCP requests, never decides**: no tool approves, rejects, accepts a risk,
  approves a false positive or changes an integration, and deleting for good and
  widening the scan scope always wait for the person on our page.
  A write tool makes a change the person may make (a reported fix leaves the
  finding open until it is checked) or files a request that another person decides
  in the web console (four-eyes stays there). Tests keep this true: the set of write tools
  is an allowlist that needs a security review note to extend, no tool name may
  look like a decision, and `tools/list` is identical for every organization
  (tool definitions never carry tenant data).
- **Confirmation text**: the text shown on the confirmation page is cleaned of
  hidden characters when stored and again when shown, and a comment containing
  hidden characters is refused (`invalid_argument`), so what the person approves
  is exactly what is stored.

- **Tenant isolation**: the tenant is taken **solely** from the authenticated
  credential and injected into every tool call. Tools expose **no tenant
  argument**, so a caller cannot widen scope by smuggling a `tenant_id` — a
  regression test asserts this. Every backing service takes `tenantID` explicitly
  and enforces `WHERE tenant_id = ?`.
- **Least privilege**: tools run with the person's data scope (`IsAdmin=false`),
  so group scoping and the pentest-membership gate still apply. A scopeless key
  can call nothing.
- **Offboarding**: a user-scoped key stops authenticating the moment its owner's
  membership is suspended or removed.
- **Every call is in the audit log**, also one that fails inside the server or
  names a tool or prompt that does not exist (resource `unknown`, with
  `requested_name`; a connection that keeps inventing names gets 10 such
  entries and then two a minute). The entry keeps the tool's own argument
  names, the value of ids and filters only when it is one word (at most 64
  characters) or a number, and the number of arguments the tool does not have;
  every other value is `<redacted>`.
- **Network policy**: the organization IP allowlist (`security.ip_whitelist`)
  runs right after credential auth, for both MCP credentials (an `oct_` key
  and an OAuth access token) exactly as on the REST API: a credential used from
  outside the listed networks gets `403 IP_NOT_ALLOWED`. The gate keys on the
  principal (an organization member), not the credential type, so OIDC tokens
  and any later credential are bound too; only principals without a user
  (sensor keys) stay outside it. The chain is `[Origin check, 401 challenge,
  per-IP rate limit, credential auth, IP allowlist]` (`routes/mcp.go`).
- **Rate limit**: a per-IP limiter runs before auth, and a per-credential budget
  after it. The budget's burst is capped at 60 requests (the hourly rate is
  unchanged), so a hijacked assistant cannot spend a whole hour in one burst. Generic list tools clamp to ≤100 rows, pentest lists to ≤50 per page.
- **Audit**: every `tools/call` and `prompts/get` (success, denied, failure) is
  audited with the tool, ids and enum arguments (free text such as `search` is
  recorded as redacted), result size, user, IP and the OAuth client.

## Connecting a client

Connect from the AI client with OAuth (the client discovers the authorization
server from the `401`), or point an MCP host at the endpoint with a key as a
bearer token:

```json
{
  "mcpServers": {
    "openctem": {
      "type": "http",
      "url": "https://<host>/api/v1/mcp",
      "headers": { "Authorization": "Bearer oct_<key>" }
    }
  }
}
```

## Key files

| Concern | Path |
|---|---|
| Protocol, dispatch, audit | `internal/infra/http/handler/mcp_handler.go` |
| Generic tools | `internal/infra/http/handler/mcp_tools.go` |
| Pentest tools | `internal/infra/http/handler/mcp_pentest_tools.go`, `mcp_pentest_discovery.go` |
| Results envelope, typed errors | `internal/infra/http/handler/mcp_results.go` |
| TLP limit for AI applications | `internal/infra/http/handler/mcp_ai_policy.go`, `pkg/domain/tenant/mcp_settings.go` (`MaxTLP`), `pentest_campaigns.ai_assistants_disabled` (migration 002074) |
| Prompts | `internal/infra/http/handler/mcp_prompts.go` |
| Guides, `about_connection`, download | `internal/infra/http/handler/mcp_guide.go`, `mcp_skills_handler.go`, `internal/app/skillpack` |
| `describe_agent`, work for connected agents | `internal/infra/http/handler/mcp_ai_agent_tools.go`, `ai_agent_work_handler.go`, `internal/app/aiagentwork`, `internal/infra/postgres/ai_agent_work_repository.go` |
| Write tools | `internal/infra/http/handler/mcp_write_tools.go` |
| Pentest queries (member-scoped paging, report selection, member campaigns) | `internal/app/compliance/pentest_queries.go`, `internal/infra/postgres/pentest_campaign_stats.go` (`GetWorkCountsByIDs`) |

## Details of a finding

Specification: [mcp-finding-details.md](../specs/mcp-finding-details.md). Without this an application reads the title, the
severity and the state of a finding. With it, `get_finding` can add three parts, only those the call names:
`include: ["description", "location", "evidence"]`.

All of this must be true at the time of the call; `details_available` says whether it is, and `details_reason` why not. `left_out`
has one entry for each part that was asked for and did not come: `[{"part": "evidence", "reason": "off"}]`.

| Condition | Else `left_out` says |
|---|---|
| The organization's switch is on (`POST /api/v1/mcp-access/settings/finding-details`, second factor, off by default; `DELETE` turns it off) | `off` |
| The application is verified, or the sign-in was by device code (the person then ticks it on a page that shows the address, program and time and says the name cannot be checked, with a fresh step-up) | `unverified_application` |
| The person agreed on the consent page after the switch was last turned on | `not_consented` |
| The connection is no `oct_` key | `api_key` |

Comments and history follow the same conditions. The newest 20 of each come, authors as `person 1`, `person 2`, and `more` in
`left_out` when there are older ones. Comments marked for the organization only never leave, and the answer does
not tell of them. The one exception: a connection reads back what it wrote itself (`own`, `finding_comments.mcp_grant_id`), because that
text came from it; an edit by a person ends that. The history has no text
a person typed (`internal/app/findingdetails/talk.go`). The other parts of `include` (`priority`, `moves`,
`requests`, `retests`, `ticket`, `task`) hold no text of a person and do not depend on this.

The grant keeps the time of the switch the person agreed under. A switch that was turned off and on again has another time, so
every person is asked again.

`internal/app/findingdetails` builds the parts. Requests, answers and output come from `aievidence.ForOutside`, so login data goes
by the same rules as for the platform's own AI.

With `location` and `evidence`, a finding in source or configuration code also names its repository (host, owner and name,
never a login, port or query), commit, branch and last line, and `evidence.around` holds the stored lines around it, cleaned
like the reported ones. `evidence.flow` holds the data flow the scanner followed, chosen and cut by `aiquestion.FlowOf` like
the one the platform's own AI reads, only for the commit of the finding; the flows of a set are read together in two
tenant-filtered queries. `code_access`, beside `untrusted_data`, says how much code is in the answer
(`recorded`: `flow`, `around`, `line` or `none`), whether every step of the flow has its code (`complete`), whether the commit is known (`pinned`), where else to read (`also`: a clone or
the person's own Git access, only for a path that is safe to open) and, without lines, why (`why_none`) and a fixed
sentence. No lines means not enough data, never a false positive. It is absent for secrets and kinds that are not shared.

`code_access` holds fixed values, with two exceptions for a repository the organization confirmed
(`internal/app/confirmedrepo`: a Git connection, a checked CI run or a repository entry of the scope) and whose asset the
person may see: `fetch` (clone address and commit) and `source` (provider, host, project and the page of the file). Any
other repository is called a claim of a report.

On top of that every text loses secrets, e-mail addresses, telephone numbers and
the form of Markdown links, and addresses lose user, password, query values and fragment. A leaked secret
gives its rule, place, facts and the lines around it with the value hidden, and texts about it only where the value could be
recognized in them (`findingdetails/secret.go`).
Pentest, red team, bug bounty, incident and threat intelligence findings give nothing here, and neither does a kind that has no line in the table `kinds`. Host names stay readable, and no rule finds everything: that is why
the switch is off by default.

Changes: every change counts its findings against the limits the organization set for an application and person (by default 1,000
an hour for fix reports and re-checks, and 50,000 a day for all changes). A refusal over a limit carries `change_limit` and
`retry_after_seconds`; `about_connection` gives a connection that may change data the limits and what is left as `change_limits`. A list of `update_findings` stops starting changes after 20 seconds, or two thirds of the time the request has left, so that it answers before the request times out; findings not reached are `not_reached`.
One list of `update_findings` tells each person concerned once. See [MCP authorization](mcp-authorization.md).

A person reads at most 3,600 findings with details in an hour, all connections together (`MCP_FINDING_DETAILS_PER_HOUR`).
Each API process counts for itself: with several processes the limit, and the audit entry about it, apply to each one, so set the number
with that in mind. The hour begins with the first finding and does not slide: 3,600 at its end and 3,600 at the start of the next can
follow each other within minutes, and a restart begins a new hour. Someone with a stolen connection can read as much: 3,600 findings an hour, only those the person may open and only
their cleaned details, until the connection is ended or the switch is off. Lower the setting if nobody checks that many. Reaching the
limit writes `mcp_grant.details_limit_reached` to the audit log, with the person and the application, once an hour, with the finding that reaches
it and before anything is refused.
The entry `mcp.tool_called` in the audit log names the parts that went
(`details_sent`), those that did not (`details_left_out`) and those that give orders (`details_suspicious`), never a text.

An address in `target`, `display_title` and `title` follows the same conditions in every tool (`shownTarget`): user and password never,
query values and fragment only for a connection that may read the details of that finding, `target_incomplete` when something is missing.

When details cannot be had, `details_help` says who can allow them. One finding is at most 64 KB; longer texts are shortened and
named in `left_out` with `cut`. A set of findings is at most 192 KB; what does not fit is not cut, it follows in the next call.

Every tool that sends details goes through `findingsAsSeen` (`internal/infra/http/handler/mcp_finding_seen.go`): the right to read
findings, data scope, campaigns, switch, consent, cleaning, size, counting and the audit note are inside. It reads a set of up to 50
findings with a fixed number of queries; a pentest finding adds one role and one campaign for each campaign, and one read more
for each finding when the person is the client.

The reason a person typed for a priority is never sent, with or without details.

## Planned (not yet shipped)

- Draft-first pentest write tools (create drafts, evidence, checklist, retests)
  with one confirmation per batch.
- The current MCP protocol revisions: structured output with output schemas,
  resource links, `resources`, and the 2026-07-28 stateless requests with the
  write confirmation as a URL-mode elicitation.
