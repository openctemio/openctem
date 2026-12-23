# Engineering rules (server, web, docs)

These are the maintainers' standing rules. Each one names where the code or CI
enforces it, when something does. The procedures live in the skills under
`.claude/skills/`.

## Security first

- Every change states its threat model and its authorization and
  tenant-isolation impact, and carries the negative tests: tenant B gets 404 on
  tenant A's object, a member without the permission or the data scope is
  refused (`api-route` skill).
- The tenant comes from the authenticated principal (user token, API key,
  sensor key), never from the body, the query string or an uploaded report.
  Every query on a tenant table, updates and deletes included, filters on
  `tenant_id` (`server/CLAUDE.md`, "Tenant-Scoped Isolation").
- Integrations and connectors resolve per-tenant credentials. A shared client
  that serves several tenants is a bug.
- Outbound HTTP goes through `server/pkg/httpsec`; client addresses come from
  it too, never from raw forwarding headers.
- Log values that came from outside through `logger.SanitizeValue`,
  `SanitizeText` or `SanitizeError` (`server/pkg/logger`). Never log secrets,
  tokens or credentials, and never return them in responses or tickets.
- Fail closed: a member with no scope row sees nothing; a missing setting
  denies. Step-up (a recent second factor) only for risky acts, an audit entry
  always.
- Row-level security policies exist in shadow mode on purpose (the policies
  are defined, RLS is not enabled; `server/internal/infra/http/middleware/rls_context.go`
  is not mounted). Isolation today is the `tenant_id` filter. Do not report the
  inert policies as a defect, and do not enable RLS without mounting the
  middleware first: every tenant query would return no rows.

## Never lose information

- Import, deduplication, merge and close never discard data. Every source keeps
  its own record: provenance per sighting, raw source fields, evidence,
  severities, references and timestamps. A merged record shows the union and the
  source of each value; conflicting values are shown side by side. An unmapped
  field is kept as source data.
- Ingest never drops a valid result silently. An unknown asset inside the job's
  targets or scope is created with scan provenance. Only correctness and
  security guards refuse outright (malformed input, a cross-tenant reference, a
  signature or lease failure, a volume cap), and every refusal is counted by
  reason, so created + updated + held + refused always equals what the sensor
  sent.
- Sensitive values found on targets (e-mail addresses, secrets, credentials in
  URLs) are kept, stored protected and shown masked by default. Revealing one is
  a separate, audited permission. Exports, notifications, logs and AI inputs
  carry the masked form.
- Finding provenance belongs to the sighting, not the finding: `findings.source`
  is the technique (sast, dast, sca, ...), not the channel that reported it
  (`server/docs/architecture/decisions/004-finding-provenance.md`).
- A finding belongs to at most one active remediation task; the finding is the
  one source of fix status.
- Add a test that the second source's data survives a merge.

## Data model and queries

- Keys that link tenant data to shared reference data are natural or
  deterministic (a CVE id, a uuidv5 over a normalised purl or CPE), never a
  random id generated at import, so the reference data can be rebuilt in any
  order without remapping tenant rows.
- Interchange documents (CTIS) carry natural keys and the producer's own
  references only, never this platform's database ids.
- List and stat reads go through the query engine's plan layer behind typed
  endpoints; it is the one place that applies tenant, data scope and visibility
  rules. Writes stay typed commands.
- Dashboard figures are pre-computed into tables and refreshed, not computed per
  request over raw rows.
- A day the platform stores or compares is a UTC day. In SQL write it with
  `pkg/sqlday`, never with `CURRENT_DATE` or `date_trunc` without a zone: those
  follow the database session (`TestNoSessionDay` refuses them).
- A change that adds a list filter, a query field, a derived table, a trigger on
  a hot table (assets, findings) or a backfilling migration is measured before
  it lands: `EXPLAIN (ANALYZE, BUFFERS)` on a synthetic large dataset with
  several tenants, trigger cost on bulk ingest, backfill time and lock duration.
  Put the numbers in the PR body.
- Watch for the "silently inert" defect shape: a worker, reaper or scheduler
  query whose filter (an inner join, a `NOT NULL` predicate, a second gate that
  undoes the first) makes rows unreachable without any error. Ask how many
  independent predicates must hold and whether they were designed together.

## Migrations (details in the `migration` skill)

- Versions are UTC timestamps from `make -C server migration-new`; a version
  only has to be unique (RFC-130). A merged migration never changes: fix with a
  new one.
- On populated tables add a foreign key or check constraint as `NOT VALID` and
  validate it in a later migration, after a rehearsal on a restored copy.
  Backfill before `NOT NULL`. Batch large updates.
- Destructive changes (drop, rename, incompatible type change) fail the
  "Migration Safety" check (`server/scripts/check-migrations.sh`) unless the
  file carries `-- expand-contract-ok: <reason>` or the PR has the
  `allow-destructive-migration` label. Say in the PR body and the changelog
  fragment whether the API must stop during the upgrade and whether data
  changes.
- Legacy may be removed without waiting a release (an "upgrade in one step"
  note), but rows move into their replacement first and audit history stays.

## Contracts and configuration

- Until 1.0, contract versions stay at v1: the sensor policy schema
  (`openctem.io/sensor-policy/v1`) and capability strings (`name@1`). Add
  optional keys in place; an old sensor refusing an unknown key is the expected
  behaviour. Deployed wire protocols are not renumbered.
- One capability is one kind of act: passive, active and intrusive work are
  never mixed in one capability, and its tier is set by its most invasive act.
- Scan settings are capability-level parameters; each tool's manifest maps them
  to its own flags. Tools update without a sensor release. A scan whose steps
  lack a tool still saves and runs: unsupported steps are skipped with a reason
  and the run ends `partial`. Safety gates (scope, intensity, approvals) are
  never skipped.
- What an operator can manage belongs in the console (stored in the database,
  secrets encrypted and write-only, applied without a restart). Environment
  variables stay for bootstrap values (database, keys, listen addresses, trust
  anchors) and as a default or a security ceiling; the UI says when a value is
  locked by the environment.
- Do not over-engineer: build for the needs that exist today, generalise on the
  third real case, and say in the design what was deliberately left out.

## Wording in committed text

- Describe the design on its own terms. No names of, or comparisons with, other
  products. Tools the code runs and standards are named where used.
- Describe extension code as an extension, an extension point or an optional
  module. `.github/scripts/check-edition-fence.sh` and the "Restricted wording"
  check enforce the rest.
- Examples use `example.com` (RFC 2606) and documentation IP ranges. Real
  customer names, domains, hosts or e-mail addresses never enter git
  ("Customer identifiers" check).
- No RFC or phase tags in code comments (link the design once at the top of the
  file). String literals that users or operators read (errors, sensor warnings,
  UI, metric help) never cite internal documents.
- No AI attribution lines in commits or PR text (`.githooks/commit-msg`, "No AI
  attribution" check). Output produced by the product's own AI agents is always
  marked as AI-produced, with its provenance in the audit log.

## Documentation

- A PR updates every document its change affects: the architecture doc and RFC
  status, the generated RFC index (`python3 scripts/rfc_index.py`), the env
  registry, in-app help and empty-state text (en and vi), the changelog fragment,
  and the public docs site (openctemio/docs) when users or operators see a
  change. The PR body says which docs changed, or why none.
- Document only shipped behaviour; mark designed-but-unbuilt parts as planned.
