# Suggested rules

Status: shipped for scan approval rules, team scope rules, license policy
rules, scan window policies, SLA policies, finding assignment rules,
exceptions (suppression rules), priority rules, scope exclusions, CI gate
policies, ticket routing rules, detection rules and ticket field mappings; the
other add-rule forms are planned (see "Coverage").

When a person clicks **Add rule**, the form opens with a short **Suggested**
list on top. Each line is one rule in plain words and a **Use** button; Use
fills the empty form below, the person reviews it and saves it through the
rule kind's own route (with its own permission, step-up, reason and audit).
A suggestion is a starting point: nothing is applied on its own.

## What is suggested

Two kinds, data first:

- **From your data**: read from the organization's own records at the time of
  the request, minus what an existing rule already covers.
- **Templates**: rules that fit most organizations, minus what an existing
  rule already covers.

| Rule kind | From your data | Templates |
|---|---|---|
| Scan approval rules | Production-like or regulated tags in use (`prod`, `production`, `prd`, `live`, `pci`, `pii`, `sox`, `hipaa`, `dmz`), with the asset count; crown jewels; high or critical assets | The rules of the Standard preset: intrusive scans, production tags, high criticality, crown jewels, more than 500 targets |
| Team scope rules (assets a team owns) | The most used asset tags not yet matched by the team's rules, a tag that names the team first; the largest asset groups | A tag made from the team's name |
| License policy rules | Copyleft, weak copyleft and proprietary licenses the organization's packages declare, with how many package links use each | Review strong copyleft in runtime dependencies, review weak copyleft, review proprietary, deny strong copyleft in runtime dependencies |
| Scan window policies | A blackout on weekdays 08:00 to 18:00 for active scans of the production-like or regulated tags in use and of critical assets | No intrusive scans on weekdays 08:00 to 18:00; no active scans of production in that time |
| SLA policies | A 14 day cap for known exploited vulnerabilities when such findings are open; critical within 7 days when critical findings are open | A common compliance baseline (critical and high 30 days, medium 90, low 180); the 14 day cap for known exploited vulnerabilities |
| Finding assignment rules (the person picks the team) | Critical and high findings when such findings are open; findings on the asset types the organization has | Critical and high findings; findings on code repositories |
| Exceptions (suppression rules) | A scanner rule (tool and rule id) with at least three findings closed as false positive, or accepted, and none fixed; the line says how many open findings of the rule it would hide | None |
| Priority rules | P0 when known exploited findings are open on crown jewels or public assets, or likely exploited ones (EPSS 50% or more) on crown jewels, with the count | The same three P0 rules |
| CI gate policies (repository) | Only when the organization's policy (saved, else built-in) is weaker than enforce, high and above, known exploited: a repository policy with those settings for the repositories with the most open critical or high findings and no policy of their own | The same policy for a repository the person picks |
| Ticket routing rules (the person picks the project) | Critical and high findings; findings on external, cloud, partner, vendor or shadow assets; findings on critical assets; each with its open findings | Critical and high findings; findings on external assets |
| Detection rules (sensitive information) | A rule that flags a page showing host names under each internal domain (the parent domain, three labels or more, of internal-scope domain assets), with the asset count | A rule for names under .internal, .corp, .local, .lan and .intranet (those no rule keys on yet) |
| Ticket field mappings (the person picks the issue type) | The Jira projects a ticketing integration already sends findings to (its default project, each routing rule's project) that have no finding field mapping; read from the integration settings only, no finding data | None |
| Scope exclusions | "Not ours" for each domain, address or repository a person marked as not the organization's (a rejected attribution with a person's decision) | None |

"Covered" means an existing rule already catches everything the suggestion
would: for scan approval, a rule with the same or a lower intensity and no
narrower condition; for scope rules, a rule matching the same tag or asset
group; for licenses, a rule with the same match (or the license's category);
for scan windows, an enabled blackout at the same or a lower tier whose
selector is the same or wider; for SLA, an active policy whose windows are all
as short or shorter; for assignment rules, a rule with the same severities or
asset types; for exceptions, a pending, approved or rejected exception with
no path or asset condition that matches the tool and rule id (a rejected one
is a decision against hiding them); for priority rules, a P0 rule, active or
not, whose conditions are all among the suggestion's; for scope exclusions,
a pending or active exclusion with the same pattern or an exclusion in effect
that matches the name; for CI gate policies, an organization policy that is
already as strict (`AtLeastAsStrictAs`), or the repository's own policy; for
routing rules, a rule of the integration with exactly the same severity,
scope and criticality conditions; for detection rules, an organization secret
rule with a keyword on the same domain, or a rule with the same id; for
ticket field mappings, a finding mapping of the same integration and project.

## Never weaken

- A rule that holds, blocks or denies something that is not held today is
  marked **Tighten** and reads "Tighten: ...". Blocking policies stay off by
  default; a tighten suggestion is offered, never presented as required.
- Nothing that lowers a protection is suggested from a template: no allow
  rules, no wider approvers. A rule that widens what is hidden or skipped (an
  exception, a scope exclusion) is suggested only when it repeats a decision
  the organization already made, never as a template, and keeps its own
  safeguards: an exception still needs a reason, a note and approval.
- Priority rules are suggested at P0 only: the first matching rule sets the
  class, so a rule at a lower class could lower a finding the default engine
  ranks higher.

## API

One read-only route per rule kind, gated by the read permission of that
kind's rules:

| Route | Permission |
|---|---|
| `GET /api/v1/rule-suggestions/scan-approval` | `scans:read` |
| `GET /api/v1/rule-suggestions/group-scope?group_id=` | `team:groups:read` (a team of another organization answers 404) |
| `GET /api/v1/rule-suggestions/license-policy` | `settings:read` |
| `GET /api/v1/rule-suggestions/scan-window` | `scans:read` |
| `GET /api/v1/rule-suggestions/sla-policy` | `settings:sla:read` |
| `GET /api/v1/rule-suggestions/assignment` | `team:assignment_rules:read` |
| `GET /api/v1/rule-suggestions/suppression` | `findings:suppressions:read` |
| `GET /api/v1/rule-suggestions/priority` | `ctem:priority_rules:read` and the priority rules module |
| `GET /api/v1/rule-suggestions/scope-exclusion` | `attack_surface:scope:read` |
| `GET /api/v1/rule-suggestions/ci-gate` | `scans:ci:read` |
| `GET /api/v1/rule-suggestions/content-rule` | `scans:content:read` |
| `GET /api/v1/rule-suggestions/ticket-mapping` | `integrations:read` |
| `GET /api/v1/rule-suggestions/ticket-routing?integration_id=` | `integrations:read` (an integration of another organization, or not a ticketing one, answers 404) |

The answer is `{kind, suggestions: [{id, source, tighten, text, params, rule}]}`:
`text` is a message key the web turns into the line (en and vi,
`ruleSuggestions.text.<text>` with `params`), `rule` the form values in the
kind's own shape. At most eight suggestions.

## Security

- The tenant comes from the token; every query filters on `tenant_id`.
  Another organization's tags, asset groups, licenses and teams never appear
  (`rule_suggestion_repository_db_test.go`, `rule_suggestions_db_test.go`).
- Counts cover only the assets the caller may list: every asset-bound count
  goes through the caller's data scope (`dataScopeCondAt`), so a restricted
  member sees counts over their own assets only (open findings are counted
  on the assets in scope, closed findings behind exception suggestions the
  same way; pentest findings, which follow campaign membership, are not
  counted) and a member with no scope
  row gets templates only. When the data scope cannot be resolved the answer
  holds templates only (fail closed).
- No writes and no audit entry (reads only). Each count is capped (`LIMIT`)
  and runs under a 3 second deadline.

## Coverage

Every web form where a person adds a rule, a policy, an exception, a window
or a mapping is listed in `web/src/features/shared/components/__tests__/rule-suggestions-gate.test.ts`:
wired (it renders the shared `RuleSuggestions`), pending, or not a rule form.
A new add-rule form that is in none of the lists fails the test; the pending
list only shrinks. Pending today: the ticket mapping's resolution rules and
the ticketing page's inbound status rows (they map a Jira resolution or
status to a request that closes findings, which widens what is hidden, and
the platform holds no decision record per Jira resolution to repeat yet),
import mappings (the useful suggestions come from the uploaded sample, which
the server does not keep) and the console's target mappings (a platform
administrator route outside the tenant suggestion routes).

## Key files

- `server/internal/app/rulesuggest/service.go`: kinds, templates, coverage
  checks, ordering.
- `server/internal/app/rulesuggest/more.go`: scan windows, SLA policies and
  assignment rules.
- `server/internal/app/rulesuggest/decisions.go`: exceptions, priority rules
  and scope exclusions.
- `server/internal/app/rulesuggest/pipelines.go`: CI gate policies and ticket
  routing rules.
- `server/internal/app/rulesuggest/content.go`: detection rules.
- `server/internal/app/rulesuggest/ticketing.go`: ticket field mappings.
- `server/internal/infra/postgres/rule_suggestion_repository.go`,
  `rule_suggestion_findings.go`, `rule_suggestion_decisions.go`,
  `rule_suggestion_pipelines.go`: the counts.
- `server/internal/infra/http/handler/rule_suggestion_handler.go`,
  `server/internal/infra/http/routes/rule_suggestions.go`: the routes.
- `web/src/features/shared/components/rule-suggestions/index.tsx`: the shared
  list and its hook.
