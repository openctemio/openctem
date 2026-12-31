# Scan stages: catalogue, planner and chaining

> Last updated: 2026-10-25. Design: [RFC-046](../rfcs/RFC-046-scans-redesign.md)
> §5 (engines and the stage catalogue; scan modes and workflows, decisions
> G1–G12). Run model: [scan-lifecycle.md](scan-lifecycle.md).
> Target gate: [active-probe-gate.md](active-probe-gate.md).

A scan runs stages. A stage is one **capability** ("discover.subdomains",
"probe.http") run by one tool. Stages are composed by **typed data**: what one
stage produces becomes what the next consumes, through the inventory and the
per-hop gate. A sensor never feeds another sensor.

## 1. The stage catalogue

`pkg/domain/stage` is the type system of scan composition. It is code-reviewed
platform data: a tenant, a sensor or a report cannot widen it.

| Stage | Inputs → outputs | Tier | Tools (default first) |
|---|---|---|---|
| `discover.subdomains` | domain → domain, subdomain | T0 | subfinder |
| `resolve.dns` | domain, subdomain → domain, subdomain, ip_address (`resolves_to`, `cname_of`); wildcard-DNS filter on (RFC-088 §8) | T0 | dnsx |
| `lookup.rdap` | domain → domain (registrar, registrant organization, name servers, dates) | T0 | rdap |
| `lookup.asn` | ip_address, network → ip_address, network (origin AS, holder, announced range) | T0 | asn |
| `discover.hosts` | ip_address, network → ip_address (live, with the probe that answered) | T1 | naabu (only for a step that names the capability) |
| `scan.ports` | domain, subdomain, ip_address, host → ip_address, host, open_port | T1 | naabu |
| `probe.http` | names, addresses, open_port, http_service → http_service, certificate, ip_address | T1 | httpx |
| `crawl.web` | http_service, discovered_url, website → discovered_url | T1 | katana |
| `vuln.templates` | web and network types → findings | T1 | nuclei |
| `check.takeover` | domain, subdomain → findings (takeover templates; a confirmed match raises `subdomain_takeover`, see `easm-dns-checks.md`) | T1 | nuclei (only for a step that names the capability; runs only the `takeover` tag) |
| `dast.web` | web applications → findings | T2 | zap |
| `secrets.code` | repository → findings | T0 | betterleaks, trufflehog, gitleaks |
| `sast.code` | repository → findings | T0 | semgrep, codeql |
| `sca.deps` | repository, container → findings | T0 | trivy, osv-scanner, grype |
| `iac.misconfig` | repository → findings | T0 | checkov, kics, trivy |
| `container.image` | container → findings | T0 | trivy, grype |
| `network_va.connector` | ip_address, host, network → findings | T1 | tenable_sc |

A registration lookup answers for the domain registered at the registry, not for each name below it: the planner hands `lookup.rdap` the registrable domain of every name (public suffix list, ICANN section), each once, for the scan's own targets and for the names an earlier step found. The sensor does the same for a name that reaches it, and refuses no name as unresolvable for this capability: it asks the registry, never the target. A domain whose top-level domain has no https RDAP service in the IANA bootstrap (many country-code domains) is reported with `whois.rdap_status = registry_has_no_rdap`; a domain the registry does not know with `not_registered`.

- **Tiers.** T0 sends no traffic to the target beyond DNS (or none at all). T1
  is non-intrusive active checking. T2 is intrusive and needs an approver and
  a verified seed (RFC-036 O3); the P0 router never plans a T2 stage.
- **Types** are stored asset-registry pairs (`configs/asset-types.yaml`); the
  table uses the input names for readability. The catalog names
  `service/http` (input name `http_service`), `service/open_port`,
  `service/discovered_url`, `application/website` and `application/api`;
  matching compares canonical pairs, so a report's `http_service` matches.
- **Fan-out.** Each stage has `max_fanout` (at most the run cap of 10 000) and a
  per-parent cap (5 000 by default: a domain with more subdomains than that is
  a suspected wildcard). An engine may lower a cap, never raise it.
- **Hop limit** (decision G5): a derived target is at most 3 discovery
  hops from the run's seeds.
- **Registry outputs.** `tools.output_types` (migration
  001040) records what each platform tool produces, backfilled from the
  catalogue. No API writes it; a DB test keeps it equal to the catalogue.
- **Validation.** `stage.ValidateGraph` checks a workflow graph against the
  capability contracts (§1.1). Every scan workflow save calls it: full save, create,
  and add, update or delete of a step, inside the save transaction. It also
  backs `POST /api/v1/scan-workflows/verify` (`scans:workflows:write`), which checks a
  draft and stores nothing. A scan workflow's steps are the graph
  (`scanrun.StepsGraph`): one node per step and one edge per dependency. A step
  the catalogue places is a capability node, with its tool as the pin. A tenant
  tool with no contract is **opaque**: an edge to or from it is a warning (it
  orders the steps and passes no data). The errors, each anchored to a node or
  an edge (422, `details.errors`):
  - an unknown, planned or cross-cutting capability;
  - a pinned tool that does not implement the node's capability;
  - an empty or duplicate node id, an edge naming a missing step, a self-loop or a cycle;
  - an edge whose port types do not meet, with the adapter that would connect them
    (`subfinder → katana`: "insert HTTP probe");
  - a port named on one side only, or a port the node does not have;
  - derived targets fed into an intrusive (T2) node, which the router never feeds;
  - more than 30 nodes or 120 edges.

  Deleting a step drops it from the other steps' dependencies. Every seeded
  system template passes (integration test).
- **API.** `GET /api/v1/scans/stages` (`scans:read`) serves the catalogue with the
  capability contracts (§1.1). It is static platform data and reads nothing of
  the tenant.

### 1.1 Capability contracts (typed ports, params, versions)

Each catalogue stage is a **capability** with a contract (`pkg/domain/stage/contract.go`)
that every implementation honors, so a workflow is wired once and any conforming
tool runs it:

- **Version.** A capability has a versioned id (`scan.ports@1`). Changing its
  ports, removing a param or adding a required output field bumps the major.
- **Typed ports.** Inputs and outputs are also expressed as **port types**, a closed set of ten:
  `root_domain`, `hostname`, `ip`, `cidr`, `service`, `url`, `repository`,
  `container_image`, `cloud_account` and `finding`. Each port type carries stored
  pairs (`url` carries `service/http`, `service/discovered_url`,
  `application/website` and `application/api`). An edge connects an output
  port to an input port of the same type. The stored `Inputs`/`Outputs` stay
  what the router and the output binding use. A unit test keeps the ports and
  the stored types equal: each type a stage takes or produces is carried by
  one of its ports, and each port carries a type the stage takes or produces.
  Technology is an attribute of `url`/`service`, not a port type.
- **Standard params** have a type (`string`, `string_list`, `integer`, `boolean`,
  `port_list`), an optional enum and optional bounds. Each implementation maps
  the params it accepts to its own config key, the key the sensor's settings
  schema declares (naabu: `top_n` → `top_ports`). A tool with no mapping for
  a param does not accept that param.
- **Required output fields** are what a report of the capability must carry.
- **By capability only.** An implementation may run its stage only for a
  step or job that names the capability (`Implementation.ByCapability`).
  naabu implements `scan.ports` and `discover.hosts`; a step that pins naabu
  without naming `discover.hosts` (every existing naabu step and quick scan)
  is a port scan, and a report that names no capability is bound to
  `scan.ports`.
- **Batch.** Each implementation states whether the tool takes a list of
  targets per task (`stage.AcceptsTargetList`). This replaces the scan
  package's hardcoded scanner map. The Tenable bridge names, which are not catalogue
  tools, keep their entry.
- **Adapters.** One table says which capability turns one port type into another
  (`hostname → url`: `probe.http`; `hostname → ip`: `resolve.dns`;
  `ip → service`: `scan.ports`; `cidr → ip`: `discover.hosts`; …). The editor offers it when two incompatible
  ports are wired.
- **Fixed tool settings.** An implementation may always run a stage with
  settings of its own, set over the step's at dispatch so a step cannot
  widen them (`stage.WithStageToolConfig`). `check.takeover` on nuclei runs
  with `tags: [takeover]` as a template scan: sensors declare only
  `vuln.templates@1` on nuclei, so the job requires `vuln.templates` of the
  sensor (`stage.RequiredCapabilities`) and does not name the stage as its
  `capability`. Every sensor version runs a nuclei job with that tag set (the
  sensor checks the tags again and refuses intrusive ones). The job carries
  `step_capability: check.takeover@1` for the platform only: ingest binds the
  report to it, so its findings are external attack surface findings. They
  take the existing takeover path: a takeover template match in a
  command-bound nuclei report on an asset the command covered confirms an open
  `dangling_cname` as `subdomain_takeover`.
- **Taxonomy v1** lists 22 capabilities. The routed stages above have
  implementations. Seven are **planned**: they have a contract but no routed
  implementation (`intel.passive`, `detect.services`,
  `fingerprint.tech`, `check.tls`, `host.credentialed`,
  `cloud.posture`, `verify.finding`). They are served with `available: false`
  and are invisible to `Lookup`, `ForTool` and `ForCapabilities`, so no step
  can run one and no tool's routing changes. `verify.finding` is
  cross-cutting (retests), never a workflow node.

`GET /api/v1/scans/stages` serves every capability with its contract and
implementations, plus `port_types` and `adapters`.

**Tool Contract v1** ([RFC-055](../rfcs/RFC-055-tool-contract-v1.md),
[tool-contract.md](tool-contract.md)) moves the contracts to one shared
source, the `github.com/openctemio/contract/capability` taxonomy, which the SDK
and the sensor read too. The taxonomy keeps every id above. It adds:
- phase and CTEM stage;
- ATT&CK, D3FEND and CAPEC references;
- required output as CTIS path rules, in place of the abstract field names;
- `discover.cloud`, `sbom.generate` and `import.file`.

Tools then declare `implements: [{capability: scan.ports@1, params: …}]` in
their descriptor. The per-tool maps in `contract.go` (`toolParams`,
`batchTools`) and the per-step tool settings become descriptor lookups
behind the same functions. A built-in name fallback stays for sensors
without descriptors, for one release train.

### 1.2 Capability nodes: tool selection and settings

A scan workflow step is a **capability node**. It names a capability and picks its
tool in one of three ways (`tool_selection` on the step response):

- **auto** (no tool, no `prefer_tools`): any implementation of the capability,
  in catalog order, with the default first, then the organization's declared
  tools that implement it, by name (below);
- **prefer** (`prefer_tools`, migration 001176): the listed tools, in that
  order. Each must implement the capability (a catalog implementation or one
  of the organization's declared tools);
- **pin** (`tool`): that tool only (strict, G10).

**Declared tools** (a tool an organization's sensor reports with a valid
contract, `tool-contract.md` §6) are offered by capability like any
implementation, with no platform change for a new tool:

- A declared tool is a candidate for a node when it is active, a scanner, and
  its descriptor implements the node's `capability@major`. Only the step's own
  organization's tools are read (`ListTenantCustomTools`), and a declared tool
  never takes a catalog implementation's name.
- Its standard params map through its descriptor (`implements[].params`, kept
  on the catalog row as `metadata.params`), with the same eligibility rule: a
  param it does not take skips it with the reason.
- Its command always names the capability (`StepTool.CommandPayload`), so the
  sensor checks that the tool implements it and checks its output against the
  capability, and the hop router chains it like a catalog implementation.
- A pinned declared tool runs its step's capability the same way.
- Being picked grants nothing: an operator-installed tool runs as T2 (its
  contract's origin), so it needs a grant and scope that allow T2.

A pin and a prefer list together are refused.

Settings (`config`) follow the contract:

- **Standard params** are checked against their type, enum and bounds on every
  save. Each tool receives them under its own config key. A tool that does not
  take a standard param the step sets is **not eligible** for the node: the planner
  skips it and says why (`NO_MATCHING_TOOL`), and never drops the value silently.
- **Tool extras** go under `x.<tool>`, and only on a step pinned to that tool. On a
  pinned step a plain key is also the pinned tool's own setting, as before
  capabilities.
- On an auto or prefer step, any other key is refused: it would reach only some
  of the tools the platform may pick. `exclude` is read by the executor for
  every tool.

When a step is queued, its step run records the **capability it ran**
(`scan_run_steps.capability`, for example `scan.ports@1`) and the **tool the planner
picked** (`scan_run_steps.tool`). The tier of a capability node is the tier of its
capability: every built-in implementation shares it.

### 1.3 Starter workflows

Migration 001201 seeds five system workflows built only from capability steps
(no pinned tool), so any available implementation runs them:

| Workflow | Steps |
|---|---|
| Discover | `discover.subdomains` → `resolve.dns` → `probe.http` |
| Discover + Vuln | `discover.subdomains` → `resolve.dns` → `scan.ports` → `probe.http` → `vuln.templates` (fed by the probe and the ports) |
| Web app | `probe.http` → `crawl.web` → `vuln.templates` |
| Network | `discover.hosts` → `scan.ports` → `probe.http` → `vuln.templates` (Host discovery added by migration `network_workflow_host_discovery`) |
| Code / CI | `secrets.code`, `sast.code`, `sca.deps` and `iac.misconfig`, in parallel |

They are tagged `starter`. The new-scan wizard offers them first, next to a
single check. An integration test checks that each passes the graph check
and resolves a seeded platform tool for every step. The presets they replace
are deactivated, not deleted.

#### Template updates

A tenant's copy of a system workflow keeps its lineage
(`scan_workflows.source_template_id` and `source_spec`, migration
`workflow_template_lineage`): the template it was made from and that
template's settings and steps as the copy last took them (the base). Both
clone paths record it. Copies made before the lineage existed got it from the
audit event of the copy (same tenant) or, without one, from a system template
whose name they have ("Network", "Network (Copy)") when they share a step
key. Their base is their own steps.

When the template changes (a migration adds Host discovery to Network, for
example), `GET /scan-workflows/{id}/template-update` offers the copy the
changes since the base that it can take (`scanworkflow.TemplateChanges`):

- a step the template added that the copy does not have (`add_step`);
- the dependencies of a step the template rewired, when the copy's step
  still depends on what the base had (`depends_on`).

A step the template removed, renamed or reconfigured is not offered: the
copy's step is the tenant's. The builder shows "Update available: add Host
discovery" with a preview of each change. `POST .../template-update/apply`
(scan workflows write) applies it like a published draft: checked, steps
replaced in place, version moved on and pinned, the base moved to the
template, audited (`scan_workflow.updated` with `template_update: applied`
and the changes). It is refused while the copy has an unpublished draft and
when the template changed since the preview (`template_digest`, 409).
`POST .../template-update/reject` keeps the copy and moves the base
(audited). A tenant workflow is never changed without one of these calls;
every lookup is by the caller's tenant (another tenant's copy is not found)
and the source must be a system template (flagged and owned by the system
tenant).

#### EASM recon set

Migration `easm_workflow_depth_templates` adds the recon set: system
workflows tagged `easm-recon`, each a capability graph with delta gating and
continue-on-failure on (§1.5). Discover, Discover + Vuln and Web app are
superseded by Subdomains, Standard recon and Web: deactivated, not deleted,
so scans and copies made from them keep working.

An inactive system workflow is retired. `scan_workflows.superseded_by` names the
workflow that replaces it (empty when there is no direct replacement). The list
hides retired workflows unless `include_retired=true`; each carries `is_retired`
and `superseded_by`. A retired workflow cannot start a new scan or be copied (a
validation error names the replacement). A scan already on it keeps running, and
the detail of a tenant copy made from it carries `based_on_retired`.

| Workflow | Graph (→ dependency, ∥ parallel) | Passive | Standard | Deep |
|---|---|---|---|---|
| Passive discovery | subdomains ∥ rdap → dns → asn | every step (all T0), no announced ranges | + announced ranges | + every DNS record type |
| Subdomains | subdomains → dns → http ∥ takeover (optional) | discovery and resolution | + web probe | + every DNS record type |
| Standard recon | subdomains → dns → http ∥ ports ∥ asn → screenshots (optional) ∥ crawl ∥ services (optional) → templates (after http and crawl) | discovery, resolution, ASN | top-1 000 ports (cap 1 000), templates critical/high/medium (cap 500), no crawl | same ports (cap 5 000), crawl (cap 200), templates down to low (cap 2 000) |
| Web | http → screenshots (optional) ∥ crawl → templates | refused at save (no first step runs) | templates critical/high/medium, no crawl | + crawl, templates down to low |
| Deep recon | Standard recon + rdap + takeover (optional), crawl from Standard, higher caps | T0 steps | as drawn | deepest params and caps |

**Stage I/O.** The chain is typed end to end with the ports of §1.1: seeds
(`root_domain`, `cidr`, `ip`) → `discover.subdomains` (`hostname` candidates)
→ `resolve.dns` (resolved `hostname` and `ip`; wildcard answers dropped per
parent) → `probe.http` (`url`, with the address's CDN/edge record) and
`scan.ports` (`service`) → `detect.services` (`service` with product),
`capture.screenshot` (evidence on `url`), `crawl.web` (`url`) →
`vuln.templates` (`finding`). The wildcard verdict and the edge class are
attributes the next stage reads, not port types. An edge whose types do not
meet is refused by the builder and by every save.

### 1.4 Workflow preview

`POST /api/v1/scans/workflow-preview` (`scans:write`) answers what a workflow
scan would do if it started now, without creating anything
(`internal/app/scan/workflow_preview.go`):

- **Per step:** the capability, the tier, the tool `ResolveStepTool` picks, and the
  tool's sensor availability in the scan's zone. The step is blocking when the
  trigger's `NO_SENSOR_FOR_TOOL` check would refuse it. The code and message are
  the trigger's, and a unit test asserts this parity.
- **Targets:** the zone routing preview with scan type `workflow`, which runs the
  trigger's target resolution, scope exclusions and zone plan. The sample is cut
  to 20 targets.
- **Scan windows:** `targets.windows`, the targets that wait for their scan
  windows and until when, at the workflow's highest tier; a target whose
  windows never open blocks (`SCAN_WINDOW_NEVER_OPENS`).

The workflow must be the organization's own or a system workflow (otherwise
404). The new-scan wizard shows the preview on its last step.

### 1.5 Depth, run policies, optional steps and run rules

**Depth.** A workflow scan has a depth (`scans.depth`: `passive`, `standard`
or `deep`; default standard), copied into each run's context (`depth`) and
sent with the scan API (`depth` on create, update, read, export and the
workflow preview). Every step reacts to it:

- `passive` runs only steps that send nothing to the targets (T0); any
  other step is skipped with "this step sends traffic to the targets, and the
  scan runs at Passive depth". Independent of intensity.
- A step's **run policy** (`scan_workflow_steps.run_policy`) may set
  `min_depth`: below it the step is skipped with the reason.
- **Port set.** A port scan step (`scan.ports`) whose config, after its
  depth's params, names no ports (`ports` or `top_n`) gets the platform's
  set, the top 1 000 ports (`stage.DefaultTopPorts`), mapped to the tool's
  key (a declared tool through its descriptor's params). The sensor's own
  default (the top 100) is never relied on. A single-tool port scan, and
  every coverage run, gets the same default. `full` runs only when set.
- `depths.<depth>.params` are standard params of the step's capability,
  merged over its config at dispatch, before the tool is resolved (a tool
  that does not take a param is not eligible, as for config). Checked on
  every save against the contract: standard params only, never tool extras
  (`x`) or executor keys, each with its type and bounds, and the config at
  each depth valid as a whole. A step outside the catalog may not set them.
- **Capability depth defaults** (`stage.DepthDefaults`): the lowest layer,
  under the step's config and its depth's params, filled once the tool is
  resolved and only for params that tool takes (a default never makes a tool
  ineligible). `vuln.templates`: severity low to critical at `standard`,
  info to critical at `deep` (research 426 decision OD-1). Info matches are
  filed as info exposures, not findings (exposure-taxonomy.md, "Template
  scanner info matches"). Continuous coverage runs the two severity sets as
  two passes with their own ledger keys, so no template runs twice: the
  regular `vuln.templates` pass at severity low to critical, and the info pass
  (`vuln.templates_info`, the same stage at severity info only) on a slower,
  configurable cadence (asset-coverage.md, "Info pass"). The built-in recon workflows' template steps carry
  the same values in their depth params (migration 20261104164815, which also
  updated tenant copies still holding the earlier built-in values). The
  workflow preview shows the defaults with the depth's params.
- `depths.<depth>.max_targets` caps what the hop router hands the step
  (lower-only: it never raises the stage or run cap); the rest are recorded
  `over_cap`.
- A scan whose depth skips every first step of its workflow is refused at
  save (`DEPTH_RUNS_NOTHING`). The trigger checks a step's tool only when the
  depth runs the step.
- Depth never raises a tier: intensity, the scope entry's tier and the
  claim's tier check still decide. A passive-depth run refuses, before any
  command exists, a resolved tool that reaches its targets.

**Optional steps.** `run_policy.optional` marks a step that waits for a
tool. The graph check accepts a planned capability (§1.1) only on such a
step, as a warning (`CAPABILITY_WAITS_FOR_TOOL`), and still types its
connections. At dispatch, when no tool implements its capability
(`NO_MATCHING_TOOL`), the step is skipped with "available when a tool that
runs <capability> is installed", never failed and never silent. "No tool"
is the same answer whether the catalog lists implementations or the
capability falls back to the tool registry lookup (a planned capability),
whose no-match is never an error. Since §1.6 a required step without a tool
is skipped the same way; `optional` still decides what readiness reports.

Workflow readiness (`GET /scan-workflows?include=readiness` and the New Scan
picker; information only, never a refusal, §1.6) follows this rule: an optional step that no installed and enabled tool implements
is reported with step state `skipped` and its reason, and does not count
toward the workflow's state, so the workflow stays `ready` or `waiting`. An
optional step whose tool is installed keeps its sensor state (the run
dispatches it). A workflow whose every step is skipped is `blocked`. Each
step carries a stable reason `code` (`sensor_offline`, `no_sensor_yet`,
`ci_only`, `no_tool`, `tool_disabled`, `tool_not_installed`,
`tool_not_allowed`, `no_sensor`) and the `tools` it names, which the web app renders in the
reader's language; the workflow list badge opens the steps, their reasons
and the fix link. A `ready` step also names the `tool` it runs with (the
first candidate that can run now), so the scan wizard summary says "runs
with <tool>" per step.

**Run rules** (workflow settings, both off for existing workflows; omitted on
an update means unchanged):

- `continue_on_failed_dependency`: a step runs once every dependency is
  terminal, on the seeds and on what the dependencies that produced results
  found (the hop router reads only those). A step left with nothing it can
  take settles with no inputs. Without the setting, a dependent of a failed,
  skipped or timed-out step is skipped (unchanged).
- `delta_gating`: heavy chained stages (`stage.Heavy`: `vuln.templates`,
  `crawl.web`, `capture.screenshot`, `detect.services`) take only the
  derived targets that are not done since the previous completed or partial
  run of the same scan (`PreviousRun`). A target is done when its asset was
  first seen before that run started, has no `asset_change_events` row
  since, and either that run planned it for the same step key and the step
  completed within the stage's max age (7 days; 30 days for `capture.screenshot`), or the coverage ledger has
  it `covered` for the capability and not due. A partial, failed or skipped
  baseline step is never done, so truncated work is redone. Done targets are
  recorded `unchanged` in `scan_run_targets`; a heavy stage left with none
  settles at once with "nothing new since the last run: N unchanged" and no
  command. No previous run, or a baseline the store cannot read, gates
  nothing (gating only saves work). Seeds are never gated. Every read is
  scoped to the run's tenant, and run targets carry composite tenant keys.

**Scan step params.** A scan may override the standard params of single
steps without copying its workflow, so a system (read-only) workflow can be
tuned per scan. `scans.step_params` is `{"<step_key>" | "*:<capability>":
{"<param>": value}}`: a step-key entry applies to that step, a
`*:<capability>` entry (for example `*:vuln.templates`) to every step of the
capability, and the step-key entry wins. The map is sent with the scan API
(`step_params` on create, update, read, export and import; omitted on update
= unchanged, `{}` clears) and copied into each run's context
(`step_params`). The layers of one step's params, lowest first: the step's
`config`, its depth overlay, the scan's step params; the dispatch merges them
before the tool is resolved (`stepAtDepth`), so the override also decides which
tools are eligible. Checked on every save against the capability contract
(`stage.ValidateStandardParams`): each key names a step of the scan's
workflow or a capability that workflow runs, standard params only (no tool
extras, no executor keys), each with its type and bounds, and for template
steps the same severity and tag checks a workflow step gets, including the
tags the sensor tier refuses (`intrusive`, `default-login`, `dos`, `fuzz`,
`fuzzing`, `bruteforce`, `brute-force`). At most 50 entries of 20 params.
Only a workflow scan takes them. The update audit entry names the entries
that changed. Writing them needs the scan's own permission (`scans:write`);
the workflow and the scan are read inside the caller's tenant.

**Versions.** A run pins its workflow's version: the run policy is part of
the version's spec (left out when empty, so the digest of a workflow without
policies is unchanged), and a copy of a system workflow keeps its steps'
policies and prefer lists.

**Drafts.** The builder edits a draft, never the steps runs read
(`internal/app/scanrun/draft.go`, table columns on `scan_workflows`, every
statement fenced by `tenant_id` and `NOT is_system_template`):

- `PUT /scan-workflows/{id}/draft` (scan workflows write) stores the steps and
  node positions whatever their state, with the issues the graph check finds,
  so an edit is never lost to a problem fixed later. `GET` reads it
  (scan workflows read); `DELETE` discards it and the published steps stay.
- `POST /scan-workflows/{id}/publish` checks the draft again; a blocking issue
  refuses it and keeps the draft. Otherwise the steps are replaced in place
  (each keeps its id and run history), the positions saved, the version moved
  on and written to the immutable version store (`scan_workflow_versions`,
  which runs read and pin), and the draft removed. A failed version write
  fails the publish.
- A system template has no draft (read-only for tenants), a retired workflow
  takes none, and a template update is refused while the copy has an
  unpublished draft.

**Preview.** `POST /api/v1/scans/workflow-preview` takes `depth` and returns
per step `skipped` (`DEPTH_SKIPPED` or `TOOL_NOT_INSTALLED`; a skipped step
never blocks), `depth_params` and `max_targets`.

### 1.6 Steps nothing here runs

A scan runs as far as the organization's tools and sensors support. A
workflow is usable before every step has a tool: coverage grows as tools and
sensors are added, and a run does the work it can.

**Create and save never refuse for tools or sensors.** Saving a scan, or
saving or activating a workflow, is not refused because a step's tool is
not installed, is turned off, has no sensor, or because no tool implements a
step's capability. What still refuses is a definition that is wrong in
itself: a step with neither a tool nor capabilities, capabilities that name
more than one kind of scan, a collector or connector as a workflow step, an
unknown tool name or a setting the validator refuses. Readiness keeps
reporting each step's state so the person sees what will run.

**At trigger time** (manual, scheduled or retried, the same path), after the
safety gates, each step the run would start at its depth is checked, all
lookups scoped to the scan's organization:

| Why the step does not run | Step run code |
|---|---|
| No active tool implements its capability | `NO_MATCHING_TOOL` |
| Its pinned tool is not installed | `TOOL_NOT_INSTALLED` |
| Its tool is turned off (platform or organization) | `TOOL_DISABLED` |
| No online sensor may run its tool (in the scan's zone when pinned) | `NO_SENSOR_FOR_TOOL` |
| Sensors have its tool, but none of them reports a capability its job requires | `NO_SENSOR_FOR_TOOL` |
| It needs the results of a skipped step | `DEPENDENCY_SKIPPED` |

Such a step run is created `skipped` with the code (`error_code`) and the
reason in words (`skip_reason`); it is never queued and dispatches nothing.
`DEPENDENCY_SKIPPED` follows `depends_on` transitively, except in a workflow
with `continue_on_failed_dependency`, whose dependents run on the scan's
targets. The run starts with every other step. When every step it would
start is skipped the trigger is refused with `NO_RUNNABLE_STEPS` (400),
whose message names each missing step and why (at most five, then "N
more"). A member's "Run now" creates nothing (the refusal is its answer and
is audited); an automatic trigger is recorded as a blocked run.

**During the run** a step whose capability no tool implements when its turn
comes (a tool was turned off meanwhile) is skipped with `NO_MATCHING_TOOL`
instead of failed, and its dependents are skipped with `DEPENDENCY_SKIPPED`.
So is a step for the organization's own sensors when none of them reports what
its job requires (`NO_SENSOR_FOR_TOOL`): no sensor would ever claim the job and
the run would wait for its deadline. A sensor that reports it and is offline
keeps the step queued, as before.

**At claim time** a scan task whose tool the organization retired as a
source on the claiming sensor ([source retirement](source-retirement.md)) is
never sent to it. Another sensor of the organization that runs the tool
takes it; when the task is pinned to that sensor, or no other sensor may
run it, the task fails at claim and its step is skipped with
`SOURCE_RETIRED` (never failed, so `fail_fast` does not stop the run), its
dependents with `DEPENDENCY_SKIPPED`.

**Outcome.** A run in which a step was skipped for a missing tool or sensor
(or `SOURCE_RETIRED`) ends `partial` ("N of M steps were skipped because no
tool or sensor here runs them"), never `completed`; it is `failed` when
steps failed and none produced results, or when no step produced results
and one was refused with `SOURCE_RETIRED` (the run's message names that
step, its reason and the code). A step skipped for its condition, depth or intensity
is a choice, not a gap, and does not make a run partial.

**Safety gates are not bypassed.** Scope (exclusions, ownership, act scope),
intensity, approvals and the passive-only entitlement run before the step
check and refuse as before. The entitlement and approval checks read the
whole workflow, skipped steps included, so a skip never lowers what they
judge; a skip only narrows what is dispatched, and claim-time gates still
check every job.

**Run view.** `GET /scan-runs/{id}` lists each step run with `status`,
`error_code` and `skip_reason`; the run map node carries `reason` (the code)
and `skip_reason`. The console explains each code in the reader's language
with its fix (scans.failure.* keys).

Code: `internal/app/scan/step_support.go` (trigger), `internal/app/scanrun/run.go`
(`noToolSkip`, `skipBlockedSteps`, run outcome), `internal/app/scanrun/step.go`
(`StepToolSkips` for a workflow run started without a scan).

## 2. The planner: one dispatcher, capability → tool

Every scan workflow step command is built on one path:
`scanrun.Service.queueStepForExecutionWithSettings`. The scan trigger hands a
workflow's first steps to it (`scan.StepQueuer`, wired as
`s.Scan.SetStepQueuer(s.Pipeline)`); unwired, a workflow scan is refused. The
payload comes from one builder, `scan.StepCommandPayload`.

- **F1.** A step that named only a capability passed validation
  but its command carried no `scanner`, so the sensor failed it with
  `scanner not found: `. `scan.ResolveStepTool` now decides the tool, with the
  same rule for validation (scan trigger and scan workflow checks) and
  dispatch, and the payload always names it in `scanner` and
  `preferred_tool`.
- **Resolution (decision G10).** A pinned tool is strict. A capability
  that names one catalogue stage (`scan.ports`, or a word such as
  `portscan`) runs the first active platform implementation of the stage,
  the default first; a collector or connector is never picked; none active is
  `NO_MATCHING_TOOL`. Capabilities naming several stages are refused
  (`STEP_CAPABILITY_AMBIGUOUS`), never guessed. Capabilities the catalogue
  does not know fall back to the tenant's tool lookup (tenant-scoped, platform
  tools first). Platform implementations are read with
  `GetPlatformToolByName`, never another tenant's tool of the same name.
  After them come the organization's declared implementations (§1.2); a
  failed lookup of those fails the step rather than reading as "none".
- **Target kinds (RFC-088).** After the type gate, every target of a step
  goes only to a stage that takes its kind (`stage.AcceptsKind`): a name, an
  address, a network range, a URL or a service. A typed-in target is
  decided by its kind; an inventory target by its stored type, except a
  range, which is decided by kind whatever its type. A range reaches only
  `scan.ports` (which expands it itself) and network lookups
  (`lookup.asn`, connector network scans); never `probe.http`,
  `crawl.web` or `vuln.templates`. A step left with nothing fails with
  `INCOMPATIBLE_TARGETS`; a chained step keeps an empty seed list. A
  single-scanner scan applies the same rule for its scanner's stage and
  counts what it left out as incompatible.
- **F2.** A step condition the scheduler cannot evaluate (`expression`, or a
  type this version does not know) never passes; the step is skipped with
  "Condition type ... cannot be evaluated". `SetCondition` already refused
  expressions; this covers rows stored before that check.
- **Own sensors only.** A scan with `run_on_tenant_runner` carries
  `tenant_runner_only` in its run context; the dispatcher never sends any of
  its steps to platform sensors, whatever the template prefers. The flag and the scan's routing tags stay on the platform: they are not part of the job payload a sensor receives. (Steps after
  the first used to ignore it.)
- **No step is pinned to one sensor.** A step command goes
  to the run's zone (stamped with it), to the platform queue, or to the
  tenant's sensors, and is left unpinned: the claim predicates (zone, tool,
  grant, refusals) and the scan window hold decide which sensor takes it and when. `SelectSensor` only
  decides platform versus tenant now; it no longer picks a sensor.
- **Chunks.** A step whose tool takes a target list (the catalogue's `batch`
  flag) and whose planned targets exceed its capability's `chunk_size` is cut
  into chunks of that size, one unpinned command each, all naming the step
  run. Every eligible sensor takes a share by pull, a lease that runs out puts
  a chunk back in the pool for another sensor, and the step settles with its
  last chunk through the batch logic (`checkStepBatches`: every chunk failed
  means failed, some failed means partial). Sizes come from the capability
  contract, not from the tool: `resolve.dns` and `probe.http` 200,
  `discover.subdomains` and `scan.ports` 50, `vuln.templates` 25,
  `crawl.web` and `dast.web` 10; the code, image and connector capabilities
  are not cut. An active capability with an address budget also closes a
  chunk before its addresses would pass the budget (`scan.ports`: 1 024
  addresses, `discover.hosts`: 4 096 addresses in chunks of at most 64
  targets; RFC-088 §6): a range piece weighs its address count, any other
  target 1, and a target heavier than the budget gets a chunk of its own.
  The target gate cuts every range into pieces of at most /24 (IPv6 /120),
  so a /16 port scan is 64 chunks of four /24s that every eligible sensor
  shares. Chunks are cut from whole hosts (`host_chunks.go`,
  `politeness.GroupKeys`): every target of one host is in one chunk. One host
  is a name with its URLs and services, an address with its `address:port`
  forms (a port never makes a separate host), a range with the addresses of
  its buckets, and a name with the addresses the inventory says it resolves
  to (`resolves_to`, read for the step's names when it is cut). So two chunks
  of a step never hold the same host and never wait for each other. The step
  gets as many chunks as its size and budget need, each filled to an even
  share in the order the hosts appear (450 targets of size 200 are three
  chunks of 150). A host larger than a chunk gets chunks of its own, which
  run one after the other as they would in one chunk. A one-target tool keeps
  one command per step. If a later
  chunk cannot be created, the ones already created are canceled.
  Where the chunks went: `GET /scan-runs/{id}/stages` gives each stage
  its chunk counts by state and the share of each tenant sensor that took
  one (`StepSensorShares`, tenant-scoped; platform jobs are counted as
  platform without the platform sensor's identity). The run panel shows them
  per lane and on the workflow graph, and the workflow preview shows each
  step's chunk size and how many sensors can work on it at once
  (`max_parallel_sensors`: every online eligible sensor for a chunked step,
  one otherwise).
- **One sensor per host** (platform-side politeness, migration 001186). A
  chunk of an active stage (T1 and above) records the hosts it sends traffic
  to in `commands.host_keys` (lower-case name or address, no scheme, port or
  path). The poll offers, and a claim takes, such a chunk only while no other
  acknowledged or running command of the tenant holds one of its hosts
  (`hostFreePredicate`). Addresses and ranges know about overlap (RFC-088
  §6): an address chunk also holds an `in:` marker of its /24 (IPv6 /120)
  bucket, a range piece holds the `net:` key of each bucket it covers, and
  a chunk waits while another holds a key it conflicts with
  (`command.HostKeyConflicts`): the same name or address, or a range and an
  address in its bucket, either way round. Two addresses of one bucket still
  run in parallel. Claims serialize on the keys with transaction
  advisory locks (`lockHostKeys`; a bucket marker and a range key of the
  same bucket share one lock), and a batch claim takes one chunk per host
  and never a range with an address inside it. A platform sensor's claim
  (`get_next_platform_job`, migration `platform_jobs_host_keys`) applies the
  same predicate and the same bucket locks, then checks again, so a platform
  sensor and a tenant sensor never take overlapping hosts at once. Only acknowledged and running commands count, so a finish, a failure,
  a release or an expired lease frees the hosts with nothing to clean up.
  Passive stages carry no keys. Keys are tenant-scoped, so another tenant's
  work never holds a tenant back.
  **Every command, one choke point** (research/130). `CommandRepository.Create`
  gives every command its keys (`command.AssignHostKeys`), whatever path
  built it: a single-scanner or quick scan, a zone fan-out, validate,
  retest, a platform job. Keys the caller set (a scan run's stage-aware
  keys) win, then a payload's own `host_keys`, else the keys of the
  payload's `target` and `targets` in its `network_id`: exactly the keys a
  sensor computes when none are sent, less the keys of local filesystem
  paths (a code scan of `.` or `/src` is on the running sensor's own disk
  and never holds another sensor back). They are written into the payload
  too, so the two sides never disagree. A follow-up of unfinished targets
  holds only the keys of its remaining targets among its parent's. A
  startup pass (`BackfillPendingHostKeys`) keys pending commands queued
  before this rule, in the column only: their payloads stay exactly as
  queued. Only `Create`, the follow-up and the window-hold copy
  insert commands (a test fails on any other `INSERT INTO commands`).
  **One key function on both sides** (RFC-090): the keys are computed by
  `github.com/openctemio/contract/politeness` (the CTIS contract), which the sensor runtime
  uses too, and every catalog-stage chunk carries the keys the platform
  holds for it in its payload (`host_keys`; an empty list for a passive
  stage). The sensor's local per-host limit (`limits.per_host_concurrency`,
  default 1) admits the chunk under exactly those keys with the same
  conflict relation, so it never hands back a chunk the platform has just
  offered because the two keyed a host differently (the "its hosts are busy
  on this sensor" loop). Addresses are canonical (an IPv4-mapped address is
  the IPv4 address; `a.b.c.d/32` is the address). With a network context
  (RFC-089) the keys of private addresses and names carry the network, so
  overlapping private ranges at two sites never hold each other back;
  public addresses never do.
  **Hosts are released per target** (research/130, migration
  `command_settled_host_keys`). A running command holds a host only while
  one of its pending targets needs it. The sensor's local queue tracks each
  held command with `politeness.Holding` (ctis): when the job reports a
  target done, the keys no pending target produces are freed on the sensor
  and named on the next heartbeat (`progress.<id>.released_keys`).
  `RecordProgress` adds them to `commands.settled_host_keys`, only for a
  command that sensor holds and only keys of that command, and they only
  grow within a claim; every claim resets them. A holder counts against a
  pending command only through a conflicting key it has not released
  (`holdsUnsettledSQL`, also in `get_next_platform_job`), so the next
  tool's work on a host starts as soon as this one is done with it. A
  bucket marker stays held while a pending address of the bucket does. Poll
  cost, measured on 300k commands with 2,200 running holders (70 keys each,
  half with released keys) and 5,000 pending commands of one tenant: the
  per-row host probe stays one GIN bitmap scan (about 0.05 ms), and the
  release check adds no measurable time.
  Not yet: the candidate tool list per chunk (claim by any candidate),
  placement modes and a spread cap.

## 4. Report output-type binding (decision G12)

`internal/app/ingest/output_binding.go`. A report bound to a command may
carry only the asset types its tool is declared to produce or take: the
outputs of the tool's catalog stages plus the inputs it re-observes
(`stage.MayReport`). This stops a compromised or buggy sensor from planting
arbitrary assets through a legitimate command, and it is
what makes chained outputs trustworthy.

- **Quarantine mode** (the default for a tenant with no stored policy): the
  out-of-contract assets, and the findings that name them, are stored in the
  sensor result quarantine with reason `out_of_contract` and are not
  applied; the rest of the report is. If the quarantine cannot take them they
  are dropped, never applied.
- **Warn mode** (existing tenants, as set by #889): the report is applied
  whole; the tenant audit log records what was out of contract.
- An unclassified type is out of every contract. A tool the catalog does not
  know (a tenant's custom tool) has no catalog contract; unsolicited reports
  keep their own gate.
- **Declared produces.** A tool ported to the tool contract (sdk-go
  `docs/rfcs/sensor-sdk-v2.md`) declares what it produces (`asset:<type>`,
  `finding:<type>`, `dependency`) in its sensor's current manifest
  (`tools[].contract`, see [sensors.md](sensors.md#tool-contracts)). That
  declaration narrows the binding further: an asset, a finding or a
  dependency of an undeclared type is out of contract too, also for a tool
  the catalog does not know, and also in a report without assets. It never
  widens: when the catalog knows the tool, an asset must pass both. The
  declaration is read from the manifest of the sensor that submitted the
  report, under that sensor's tenant, so another tenant's sensor never
  contributes one. A sensor without contracts, or a manifest that cannot be
  read, leaves the catalog contract as the only rule.
- Every case writes a `sensor.results_quarantined` audit entry (reason,
  tool, counts, type labels) and a metric.

## 3. The hop router: chaining with a gate at every hop

`internal/app/scanrun/hop_router.go`; tables `scan_step_outputs`,
`scan_run_stage_plans`, `scan_run_targets` (migrations 001048, 001049).

- **Seeds** are the run's targets as resolved at its start, including what a
  wildcard or inventory-mode CIDR selector expanded to from the inventory
  ([scan-targets.md](scan-targets.md)); a `discover.subdomains` step takes
  only the apex of a wildcard selector.
- **E6.** A step used to receive the run's seeds whatever came before it. Now,
  when a step's direct predecessors produce asset types its stage takes (and
  produced results: `completed` or `partial`), its targets are the seeds plus
  what those predecessors produced, after the gate.
- **Data flows through the inventory only (G3).** Ingest records the assets
  each command-bound report wrote (`scan_step_outputs`), keyed by the step run
  the command names server-side (`commands.scan_run_step_id`, now set on every step
  command). A sensor's raw output is never read, and a sensor cannot attribute
  output to another step, run or tenant.
- **Stage streaming, barrier as the fallback (G4, RFC-137).** A chained stage
  no longer waits for its whole predecessor: it takes the results of each
  finished predecessor task as that task's report is ingested (§3.6). It
  waits for the whole predecessor (the barrier) when the workflow sets
  `stage_barrier`, when `SCAN_STAGE_STREAMING=false`, when it has more than
  one unfinished dependency, and for the stages §3.6 lists. A planning never
  reads a predecessor report that is still open: a pending report defers it,
  and the v2 commit calls `OnCommandIngested`, which advances the run; the
  stall repair (`stall_repair.go`) wakes a run whose wake-up was lost.
- **One canonical input per web origin.** A stage that takes web origins
  (`vuln.templates`, `crawl.web`) gets each web service once, as the
  `http_service` the HTTP probe found: the same service is not handed again
  as the port scan's `host:port`, nor as the name or address the origin is
  served on, and an open web port the probe found no HTTP on is not web
  input. A non-web open port (SSH, SMTP, a database) still reaches a stage
  that declares open ports. Dropped outputs count as `covered_by_origin`.
  Without any origin among the outputs (a chain with no HTTP probe), the
  open ports stay.
- **Open ports by name.** A port scan of a host name reports its open
  ports on the addresses (`<address>:<port>`), but a virtual host, a CDN or
  a load balancer routes by name (TLS SNI, the Host header). The HTTP probe
  after a port scan therefore also gets `<name>:<port>` for each open port
  on an address that a name the port scan planned resolves to
  (`resolves_to` in the inventory, read for the run's tenant). Only names
  the predecessor planned are used, never a new one; each `<name>:<port>`
  goes through the per-hop gate checked by name (no asset), and the sensor
  checks every address the name resolves to. A failed relation read leaves
  the address forms only. Web consumers (`vuln.templates`) are not fed this
  way: they take the origins the probe found. Continuous coverage applies the same
  rule to its HTTP probe batches ([asset coverage](./asset-coverage.md)).
- **The per-hop gate.** Each candidate: the stage takes its stored pair; the
  name parses strictly (host, IP, host:port or an http(s) URL without
  credentials; no control or bidi characters; at most 2 048 characters);
  hop ≤ 3 (G5); per-parent and per-stage caps; then `scan.ResolveDispatchTargets`,
  the one gate of every active path: target validator (internal, metadata and
  link-local addresses), scope exclusions, act scope of the run's actor (the
  person who triggered it, else the scan owner), zone routing (a chained
  step never leaves its run's zone), and the ownership gate. A **T0** stage
  runs it with `PassiveOnly`: only rejected names (tombstone, rejected record,
  rejected parent) are refused, so a `needs_review` name may be resolved. A
  **T1** stage takes only what `easm.ActiveGate` allows. A **T2** stage is
  never fed derived targets (`STAGE_NOT_CHAINABLE`).
- **Hops.** A hop counts only when the chain reaches a new
  name: a port, service or URL on a host the run already reached keeps that
  host's hop; a subdomain of a parent name is one hop further; a resolved
  address or alias is one hop beyond the furthest parent. So a six-stage
  chain on one host stays within the limit.
- **Exactly once.** `scan_run_stage_plans (run_id, stage_key)` is claimed in
  the same transaction that records the targets; a duplicate completion or
  ingest event plans nothing.
- **No inputs.** A chained stage left with no target is settled `completed`
  without a command, with `no inputs: ...` and the counts, and the run moves on.
- **Provenance and lanes.** `scan_run_targets` keeps one row per (run, stage,
  target): seed or derived, parent asset and stage, relation (`same_host`,
  `subdomain_of`, `derived`), hop, and the rule that allowed it
  (`seed`, `passive_allowed`, `gate_allowed`) or why it was skipped
  (`excluded`, `unconfirmed`, `refused`, `other_zone`, `hop_limit`,
  `over_cap`, `duplicate`, `invalid`). `GET /api/v1/scan-runs/{id}/stages`
  (`scans:read`, tenant-scoped, counts only) serves the per-stage counts.
- **Tenant isolation.** Every query is scoped to the run's tenant, and every
  row references the run and assets with composite tenant foreign keys, so a
  cross-tenant row is refused by the database. Asset merges move these rows to
  the kept asset.

### 3.6 Stage streaming

`internal/app/scanrun/stream.go`; design [RFC-137](../rfcs/RFC-137-stage-streaming.md).
Live data showed one 72-target httpx task holding the template stage for about
56 minutes until the run's deadline failed it, while handing a stage its next
task costs well under a second: the cost was the barrier, not the hops.

- **When a step streams.** A pending step whose dependencies all finished
  except one, that one queued or running with at least one completed task
  that can feed it, and whose stage feeds the step's. A completed task whose
  reach summary says it reached none of its targets (a host discovery chunk
  whose probes never left the sensor) does not count: streaming from it would
  start the step on its seeds alone, the whole range of a swept scan. Never: an intrusive (T2) stage, a web
  stage that selects endpoints since the run started (`endpoint_selector`
  other than `all`), a step with two or more unfinished dependencies, a step
  its condition, the scan's intensity or the run's depth skips.
- **Waves.** The first wave is the ordinary planning (seeds plus what the
  finished tasks produced), recorded as an open stream on the stage plan
  (`streamed`, `stream_open`). Every later ingest or task completion of the
  source plans a wave under a per-stage advisory lock: the same hop gate
  (§3) on the outputs it has not decided yet, then the same dispatch
  (placement, chunking, host keys, claim-time gate, deadline admission). A
  target is decided once per stage and run (`scan_run_targets` key): a wave
  dispatches only the planned rows it inserted, so concurrent waves never
  dispatch a target twice. Caps count the earlier waves' decisions.
- **Closing.** Once every dependency of the step finished and none of its
  reports is still open, the closing wave plans what is left, creates its
  commands, then closes the stream. A streamed step never settles while its
  stream is open: its commands are counted as batches whatever their number,
  and whoever sees "stream closed" and "no command active" last (the closing
  wave or the last command) records the outcome (`ClaimStepFinalization`).
- **Failures.** A failed source task produces no outputs and costs nothing
  else; the source ends `partial`. A wave that cannot be planned (gate error)
  is retried on the next event or by the stall repair; a wave whose dispatch
  fails, or comes too close to the run's deadline, records its targets as
  the run's unfinished targets.
- **Source fails after the step started.** A streamed step whose source then
  ends without results (failed, skipped, timed out, canceled) stops, unless the
  workflow continues on a failed dependency: its stream closes, its open
  commands are canceled (`CancelOpenByStepRun`, tenant-scoped; the holding
  sensor is told to stop), and it settles `DEPENDENCY_FAILED`, skipped when
  none of its tasks finished and `partial` when some did (they keep their
  results). It is the barrier rule (a step whose dependency did not succeed
  is skipped) applied to a step that started early. Metric outcome
  `stop/dependency_failed`.
- **Smaller source tasks.** A step a successor streams from is cut into about
  four tasks (at least 10 targets each, never above the capability's chunk
  size), so the successor starts on the first quarter of the hosts.
- **Coverage.** Coverage and closing stay per command, on the command's own
  targets and outcomes ([finding-closure.md](finding-closure.md)): a target
  counts only through the command that ran it, never because its stage was
  planned. A streamed step that loses a task ends `partial`, never `completed`.
- **Visibility.** `GET /api/v1/scan-runs/{id}/stages` adds `streamed`,
  `stream_open`, `waves`, `first_dispatch_at`. Metrics:
  `scan_stage_stream_waves_total{kind,outcome}`,
  `scan_stage_time_to_first_successor_seconds{mode}`,
  `scan_stage_barrier_wait_saved_seconds`.

## 5. Effective config of a step run

A run with no findings has to say what it looked for. Every step run records what it ran with, in two columns of
`scan_run_steps` (both nullable jsonb; old rows stay empty):

- `effective_config`: written when the step's first command is created (`scanrun.recordEffectiveConfig`, used by the
  first dispatch and by every streamed wave through `dispatchStep`). It lists the standard params of the step's
  capability that the command carries, each as `{value, source}`, plus the tool, capability and depth:
  `{"params": {"severity": {"value": ["low","high"], "source": "depth_overlay"}}, "tool": "nuclei", "depth": "standard"}`.
  The source is the highest layer that sets that value, in this order: `stage_fixed` (a setting the tool always runs the
  capability with, such as the nuclei takeover tags), `scan_override` (the run context's `step_params`, keyed by step key),
  `depth_overlay` (`run_policy.depths[depth].params`), `template_step` (the step's config) and `default_port_set` (the
  platform's top ports for a port scan that names none). A value no layer explains is left out, never guessed. The
  capability default layer is not recorded yet. Only standard params are read, so a header or credential set on a
  pinned tool never reaches the record; at most 32 params, 2 KiB per value.
- `sensor_settings`: written when the sensor's result arrives (`OnStepCompletedPartial`). It holds what the sensor says it
  ran with (`effective_settings` in the result metadata) and the config keys it ignored (`ignored_config_keys`). The
  sensor is not trusted: the document is parsed defensively, bounded (32 settings, 32 ignored keys, 256 characters per
  string, 16 KiB in), cleaned of control characters, limited to strings, numbers, booleans and short string lists, and a
  setting whose name looks like a credential (header, token, key, secret, auth, cookie) is dropped. It is shown only; no
  platform code reads it to widen anything.

Both writes go through `scanrun.StepRunConfigRecorder` and are scoped to the tenant through the step run's scan run, so a
step run of another tenant is never written. The API returns both on a step run (`effective_config`, `sensor_settings`)
and a compact `ran_with` (severity, tags, excluded tags with their source, and the sensor's ignored keys) on each node of
the run map. The console shows it on the run map card and the step panel.

In the workflow editor the inspector shows the depth overlay values of the step (standard and deep) under the step's own
settings and lets the author edit them per depth; a step setting that a depth replaces is marked. System templates show
the values read-only. The save request carries `run_policy`, so editing a workflow no longer resets its depth overlays.

