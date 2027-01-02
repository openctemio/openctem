# An exception names what it covers

- Status: Building
- Design: [suppression-rules.md](../architecture/suppression-rules.md)

## Problem

An exception (suppression rule) is meant for one class of findings: a rule of a tool, some paths, one asset. The form asks
for a rule ID or a path, so that nobody submits an exception without saying what it is for. A pattern can fill the field
and still name nothing.

## Requirements

- **R1.** A rule needs at least one criterion that narrows it: a rule ID, a path or an asset. A pattern that fits every
  value (`*` as rule ID, `**` as path, or another way to write the same) does not count as one. A tool name alone does not
  count either, as before.
- **R2.** Creating or changing a rule into one without such a criterion is refused with a message that says what to add.
- **R3.** A pending rule of this kind that is already stored cannot be approved. It can be edited or rejected.
- **R4.** Stored rules stay as they are and keep working. Lists and the detail mark them, so that people can find them and
  replace them.

## Acceptance scenarios

1. **Refused** (R1, R2)
   - When somebody submits rule ID `*`, path `**`, `**/*` or `/**`, both together, or one of them with a tool name
   - Then the answer is 400, the message names the three criteria, and no rule is stored
2. **Accepted** (R1)
   - When the rule ID is `semgrep.*`, or the path is `tests/**` or `**/*.md`, or an asset is named
   - Then the rule is stored as before
3. **Changed into one** (R2)
   - Given a pending rule for `semgrep.*`
   - When its rule ID is changed to `*`
   - Then the answer is 400 and the rule is unchanged
4. **Stored earlier, pending** (R3)
   - When an approver approves it
   - Then the answer is 400 and no finding changes; rejecting it works
5. **Stored earlier, approved** (R4)
   - Then it is still approved, the list and the detail return `covers_everything: true`, and the console marks it
6. **Another organization** (R4)
   - Then its people see neither the rule nor the mark

## Permissions and isolation

Unchanged: `findings:suppressions:write` to request, `findings:suppressions:approve` to decide, the organization and the data
scope as before.

## Data

- Migration: none. `covers_everything` is worked out when a rule is read.
- Existing data: unchanged.

## Interface

- Error text: "the rule would cover every finding: name a rule ID, a path or an asset".
- Console: the same message under the fields; the mark "Covers everything" in the list, and a note in the detail.

## Out of scope

- A rule for one asset without a rule ID or a path. It covers one asset on purpose.
- Other criteria, such as a CVE or a package.

## Tests

| Requirement | Test |
|---|---|
| R1 | `pkg/domain/suppression` `TestRule_CoversEverything` |
| R1 to R4 | `internal/infra/http/routes` `TestSuppressionRuleCriteria_Routes_DB` |
| R2, R4 (console) | `suppression-covers-everything.test.tsx` |
