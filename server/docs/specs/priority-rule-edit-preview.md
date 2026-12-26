# Preview before an edited priority rule applies

- Status: Building
- Design: none

## Problem

A new priority rule shows what it changes before it is saved. An edited one was
saved and applied at once: one wrong condition gave findings across the
organization another priority with no warning. It is solved when no edit of an
active rule moves a finding before the person has seen how many.

## Requirements

- **R1.** Saving an edit that would be in force and changes the conditions, the
  priority or the order, or that switches the rule on, opens the preview. Nothing
  is stored and the saved rule stays in force until the person applies it.
- **R2.** An edit that moves no finding (name, description), and one that leaves
  the rule off, is saved directly.
- **R3.** The preview counts what the edit really does: findings that enter the
  rule, and findings that leave it and get another priority, with the other active
  rules taken into account.
- **R4.** Closing the form by Escape, a click outside or the close button asks
  first when it holds unsaved text. Cancel closes at once.

## Acceptance scenarios

1. **Narrower conditions** (R1, R3)
   - Given an active rule that gives P0 to every critical finding
   - When it is edited to match high findings instead
   - Then the preview counts the high findings that enter and the critical ones
     that leave, and nothing is stored
2. **Back to the rule** (R1)
   - Then the form is open with the typed text
3. **Only the name** (R2)
   - Then it is saved with no preview
4. **A rule that is off is switched on in the form** (R1)
   - Then the preview offers "Save as inactive" and "Save and activate"
5. **An earlier rule wins** (R3)
   - Then a finding it decides is not counted as a change
6. **A rule of another organization** (R3)
   - Then the preview answers 404

## Permissions and isolation

- Who may do it: unchanged. The preview needs `priority_rules:read`, saving needs
  `priority_rules:write` and a recent sign-in.
- Data scope: the preview covers the findings its caller may see, as before.
- Another organization: its rule id answers 404, the same as an unknown id.
- What could be abused: a preview reads up to 20,000 findings; it keeps its limit
  of 6 per minute per organization.

## Data

- Migration: none. The draft lives in the open form.

## Interface

The preview dialog, with "Back to the rule" and "Apply changes".
`POST /priority-rules/dry-run`: `rule_id`, `evaluation_order`; answer `released`.

## Out of scope

- Switching a rule off or on from the list keeps its present confirmation.
- Drafts stored on the server and shared between people.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4 | web `edit-preview.test.tsx` |
| R3 | `internal/infra/postgres` `TestDryRunRuleEdit_DB`, `internal/infra/http/handler` `TestPriorityRuleDryRunEdit_DB`, web `dry-run-dialog.test.tsx` |
