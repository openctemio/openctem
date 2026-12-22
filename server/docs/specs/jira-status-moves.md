# Moving a Jira issue through its workflow

- Status: Draft
- Design: none (extends the ticket field mapping, `rfcs/RFC-097-ticket-field-mapping.md`)

## Problem

When a finding changes state, the platform moves its Jira issue to the status
the published mapping names, one button (transition) at a time. Real workflows
break this in ways the mapping cannot say today:

- A button can need a comment, a text that must match a pattern, a number, a
  due date or a person, and Jira's metadata does not always show it.
- Two buttons can lead to the same status with different results (for example
  "Close as duplicate" and "Verify and close"); the platform presses the first.
- A path of several buttons can stop half way and leave the issue in between.
- Values are sent as text, but number, option, user and date fields need their
  own shape.
- A rule can forbid the same account from pressing two buttons, or hide a
  button from every account but the assignee.

We know it is solved when a mapping author sees, before the first real move,
what a move needs and what cannot be known in advance, and when a refused move
tells the administrator which button and which field, never Jira's own text.

## Requirements

- **R1. Choose the button.** A mapping names the button to press for a state, by
  the button's id with its name. With no button named and exactly one way to the
  target status, it works as today. With several buttons to the target and none
  named (or the named one not offered), no button is pressed, the issue is left
  where it is, and the ticket link says so in plain words ("Jira was not moved:
  two buttons lead to Closed. Choose one in the mapping").
- **R2. Values per button.** A mapping can give a value for a field on one
  button. The value may be built from what the platform knows about the move (for
  a verified fix: how it was checked, when, and by which retest or person), is at
  least a plain sentence, and never carries more than the ticket's data level
  allows. A field that is only on that button's screen is sent with that button.
- **R3. Values in the field's own shape.** A value goes out as the field's schema
  asks: text, number, option (by id), user (by account id), date, list of those.
  A value that does not fit the shape is a mapping error that names the field
  and the button, found before the move.
- **R4. A comment where a button needs one.** When a button has a screen, a short
  factual comment goes with that button (not only with the last step of a
  path), unless the mapping says "no comment" and no button on the path needs
  one. One comment per move, never one per retry.
- **R5. Check the whole path first.** Before the first button is pressed, every
  later button on the path is checked as far as the metadata allows: it exists,
  is offered to the account, and every field it requires has a value. If a later
  step cannot be filled, nothing is pressed, and the ticket link names the step
  and the missing value.
- **R6. A refusal is explained, not retried for ever.** When Jira refuses a
  button, the ticket link shows the button's name and the field's name, and an
  advice; Jira's text is never shown or stored (it is logged at debug level only).
  The state is retried a bounded number of times and then marked as needing a
  person; it is never lost silently.
- **R7. Rules the account cannot meet.** A refusal because the same account
  already pressed another button ("separation of duties") is named as such, says
  to let a person press one of the two buttons or to exempt the account's role on
  purpose in Jira, is not retried, and leaves the finding as it is. A button the
  account is never offered (a condition such as "only the assignee") ends the path
  with a message that the account may lack the right to that button.
- **R8. Say what cannot be known.** The mapping's Check and Simulator report
  what the workflow metadata shows (buttons, screens, required fields, several
  buttons to one status, rules of a kind Jira lists in its workflow
  description) and say plainly that validators and conditions that are not
  listed cannot be seen in advance. They never claim a path will work.
- **R9. Unmapped stays unmapped.** A state with no mapping is left alone; the
  Check does not complain about it.

## Acceptance scenarios

1. **Two buttons, one chosen** (R1)
   - Given two buttons lead to Closed and the mapping names "Verify and close"
   - When a fix is verified
   - Then only that button is pressed.
2. **Two buttons, none chosen** (R1)
   - Given two buttons lead to Closed and the mapping names none
   - When a fix is verified
   - Then no button is pressed, the ticket link says the issue was not moved and
     why, and the finding is unchanged.
3. **Chosen button not offered** (R1, R7)
   - Given the named button is not offered to the account
   - Then nothing else is pressed, and the message says the account may lack the
     right to that button.
4. **Required text by pattern** (R2, R6)
   - Given a button's text field must match a pattern and the mapping builds the
     value from the check
   - When the move runs
   - Then the field is sent with that button; when Jira still refuses it, the
     ticket link names the button and the field and shows no Jira text.
5. **Number, option, user, date** (R3)
   - Given fields of those kinds are mapped
   - Then each is sent in its own shape; a text for a number field is refused
     before the move with the field's name.
6. **Comment on every step with a screen** (R4)
   - Given a path of three buttons, two with screens
   - Then the comment goes with those two, once each; with "no comment" set and
     no button needing one, no comment is sent.
7. **Later step cannot be filled** (R5)
   - Given step two needs a field the mapping does not fill
   - Then step one is not pressed, and the message names step two and the field.
8. **Rules, separation of duties** (R7)
   - Given Jira refuses the second button because the account pressed the first
   - Then the message says so, the move is not retried, and the finding is
     unchanged.
9. **Retries end** (R6)
   - Given Jira keeps refusing
   - Then after the bounded retries the state is marked as needing a person.
10. **Unmapped state** (R9)
    - Given a state with no mapping
    - Then nothing is pressed and the Check shows no warning for it.
11. **Honest check** (R8)
    - Given a workflow with two buttons to one status and a listed validator
    - Then the Check names both, names the validator, and states that unlisted
      validators and conditions cannot be seen in advance.
12. **Another organization or a connection it does not own** (R1 to R9)
    - Then the integration is not found; no request is sent with another
      organization's credentials.

## Permissions and isolation

- Who may do it: configuring the mapping needs the existing mapping permission;
  the moves run as the connection's own account, from the finding workflow.
- Data scope: unchanged; a value built from the platform's facts is limited to
  the ticket's data level (outbound content rules, redaction) and the audit.
- Another organization: the integration and the mapping are loaded
  organization-scoped; a missing one is not found.
- What could be abused: a mapping value that smuggles data into Jira (stopped by
  the outbound content rules and length limits), Jira text echoed into the
  platform (never stored or shown), a retry loop against Jira (bounded, with
  back-off and the tracker's Retry-After).
- Audit: each move records the button, its outcome and, on refusal, the button
  and field names.

## Data

- Migration: none expected. The mapping version gains optional fields (button id
  and name per state, values per button); old versions stay valid. If the build
  shows a table is needed, it is additive and called out separately.
- Existing data: unchanged.
- Size: no new list or count query; one extra read of the issue's transitions
  per path, as now.

## Interface

- Mapping editor: for each state a "Button" choice (offered only when several
  lead to the status) and a "Values on this button" list.
- Ticket link: one plain sentence when a move did not happen or was refused.
- Check and Simulator: the lines of R8. English first; Vietnamese ships with the
  web change.
- Nothing here blocks people; no new default turns anything off.

## Out of scope

- Creating Jira rules or changing workflows.
- Seeing validators and conditions that Jira's workflow description does not
  list.
- Moving an issue to another project (a different change).

## Open questions

| Question | Answer |
|---|---|
| Values built from a retest: which facts may be used by default? | Proposal: the check's kind, its time and the retest or person, no scanner output. |
| How many retries before "needs a person"? | Proposal: 3, with the existing back-off. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `app/jira`: TestRunStatusPath_ChosenButton, TestRunStatusPath_TwoButtonsNoneChosen, TestRunStatusPath_ChosenNotOffered |
| R2 | `app/jira`: TestRunStatusPath_ValuePerButton |
| R3 | `infra/jira`: TestTransitionFieldShapes |
| R4 | `app/jira`: TestRunStatusPath_CommentPerStepWithScreen |
| R5 | `app/jira`: TestRunStatusPath_PreCheckStopsBeforeFirstStep |
| R6 | `app/jira`: TestRunStatusPath_RefusalNamesButtonAndField, TestRunStatusPath_RetriesEnd |
| R7 | `app/jira`: TestRunStatusPath_SeparationOfDuties, TestRunStatusPath_ButtonNotOfferedToAccount |
| R8 | `app/jira`: TestMappingCheck_NamesButtonsAndRules |
| R9 | `app/jira`: TestMappingCheck_UnmappedStateIsQuiet |
| Isolation | `app/jira`: TestRunStatusPath_OtherOrganizationNotFound |
