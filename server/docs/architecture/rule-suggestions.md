# Suggested rules

Status: shipped for scan approval rules, team scope rules and license policy
rules; the other add-rule forms are planned (see "Coverage").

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

"Covered" means an existing rule already catches everything the suggestion
would: for scan approval, a rule with the same or a lower intensity and no
narrower condition; for scope rules, a rule matching the same tag or asset
group; for licenses, a rule with the same match (or the license's category).

## Never weaken

- A rule that holds, blocks or denies something that is not held today is
  marked **Tighten** and reads "Tighten: ...". Blocking policies stay off by
  default; a tighten suggestion is offered, never presented as required.
- Nothing that lowers a protection is suggested: no allow rules, no wider
  approvers, no exceptions.

## API

One read-only route per rule kind, gated by the read permission of that
kind's rules:

| Route | Permission |
|---|---|
| `GET /api/v1/rule-suggestions/scan-approval` | `scans:read` |
| `GET /api/v1/rule-suggestions/group-scope?group_id=` | `team:groups:read` (a team of another organization answers 404) |
| `GET /api/v1/rule-suggestions/license-policy` | `settings:read` |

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
  member sees counts over their own assets only and a member with no scope
  row gets templates only. When the data scope cannot be resolved the answer
  holds templates only (fail closed).
- No writes and no audit entry (reads only). Each count is capped (`LIMIT`)
  and runs under a 3 second deadline.

## Coverage

Every web form where a person adds a rule, a policy, an exception, a window
or a mapping is listed in `web/src/features/shared/components/__tests__/rule-suggestions-gate.test.ts`:
wired (it renders the shared `RuleSuggestions`), pending, or not a rule form.
A new add-rule form that is in none of the lists fails the test; the pending
list only shrinks. Pending today: finding assignment rules, suppression
rules, priority rules, SLA policies, scan windows, CI gate policies, ticket
routing and field mappings, import mappings, content rules, scope
exclusions and the console's target mappings.

## Key files

- `server/internal/app/rulesuggest/service.go`: kinds, templates, coverage
  checks, ordering.
- `server/internal/infra/postgres/rule_suggestion_repository.go`: the counts.
- `server/internal/infra/http/handler/rule_suggestion_handler.go`,
  `server/internal/infra/http/routes/rule_suggestions.go`: the routes.
- `web/src/features/shared/components/rule-suggestions/index.tsx`: the shared
  list and its hook.
