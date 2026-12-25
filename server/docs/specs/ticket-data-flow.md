# Data flow of a code finding in its ticket

- Status: Agreed
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

A code finding can carry the path the data takes, from where it enters to where it does harm. The ticket
names one file and one line, so the developer who fixes it has to ask for the rest. Solved when the ticket
shows the path in a few lines and links to all of it.

## Requirements

**What can be mapped**
- **R1.** `finding.data_flow` is a text attribute with the data level of `finding.location`. It is never
  changed from the ticket.
- **R2.** `finding.data_flow_code` holds the code lines of the same steps. It has the highest data level
  (Full), and no preset and no built-in ticket uses it: an administrator adds it.
- **R3.** A secret or a data exposure finding has neither value: a step can quote what must not leave.

**The section**
- **R4.** The description preset for a security bug, the built-in Jira ticket and the GitHub issue show the
  section right after the location. Without a flow there is no heading and no empty line.
- **R5.** One line per step: its number in the flow, its role (source, passes through, cleaned, sink), file and
  line, and the message of the step. What is missing is left out: no message, no line number, or no file (then
  the function name).
- **R6.** A flow of up to 8 steps is shown whole. A longer one shows 8: the first, the last, the steps that
  clean the data, then the ones the scanner marked essential, then important, then the earliest. They keep their
  own numbers and order.
- **R7.** Only the first flow is shown. When steps or flows are left out, the last line says how many and links to the
  finding.
- **R8.** The section has at most 3,000 characters and a message at most 200. When it does not fit, whole steps
  are left out by the order of R6, never the first, the last or the link.
- **R9.** The section's own words follow the organization's language (English or Vietnamese). What the scanner
  wrote is not translated.

**Untrusted text**
- **R10.** Every path and message comes from a scanner. It is cleaned, freed of secrets and encoded for the
  ticket system like the rest of the description: it adds no link, mention, image, macro, heading or extra line.
  Only the platform's own link can be clicked.
- **R11.** A path is shown as in the console: a place on the sensor's disk is reduced first.

**After a new scan**
- **R12.** The description of an existing ticket is never written again. When the path changed, the ticket
  gets one comment with the new section.
- **R13.** Changed means another file, role, message or number of steps. A step that only moved to another line
  is not a change: a commit above it would otherwise write to every ticket.
- **R14.** The comment is sent only when the ticket was created with the section, its finding is open, and the
  connection's "Comment check results" switch is on. At most one a day for a ticket, with the latest path.

**Around it**
- **R15.** A mapping somebody saved is not changed. The mapping page offers both attributes.
- **R16.** A task's ticket shows no flows: its table links to each finding.
- **R17.** A ticket opened automatically for a new finding has the section too: the flow is stored before the ticket
  is written.
- **R18.** When the flow cannot be read, the ticket is created without it.

## Why a comment and not a new description (R12)

- The platform writes the fields of a ticket once, when it creates it. It has no call that edits them.
- Jira Cloud converts a stored description and returns it in another form, so our own part cannot be
  recognised by comparing text. A visible marker could be moved, copied or edited by a person.
- Jira has no "write only if nobody changed it". Between reading and writing, a person's edit would be lost.

## Acceptance scenarios

1. **Three steps** (R1, R4, R5): the section follows the location with numbers, roles, places and messages.
2. **No flow** (R4): a finding of another kind has a description identical to the one before this change.
3. **Twelve steps** (R6, R7): 8 lines with first, last, cleaning and essential steps under their own numbers; then
   "4 more steps" and the link.
4. **Three flows** (R7): the first, then "2 more data flows" and the link.
5. **No message, no line, no file** (R5): the line has no empty part, no `:0` and no dangling separator.
6. **Generated file** (R5, R11): a long path of a build folder is shown, shortened from the left, and never breaks the
   limit; a path on the sensor's disk is reduced.
7. **A step that cleans the data** (R5, R6): shown as cleaned, kept also in a long flow.
8. **Very long messages** (R8): the section stays within its limit, first and last step and the whole link are there.
9. **Hostile text** (R10): a path or message with a link, `[~name]`, `{html}`, `@name`, an image, a line break or a
   closing code fence shows as text, in Jira and in GitHub.
10. **A token in a message** (R10): removed.
11. **Secret, data exposure** (R3): neither value exists, also when the template asks for it.
12. **Data level** (R1, R2): "Title only" sends neither; "Summary" sends the flow without code; "Full" sends code only
    when a row asks for it.
13. **Vietnamese organization** (R9): the section's words are Vietnamese, the messages unchanged.
14. **Saved mapping** (R15): renders exactly what it rendered before.
15. **Task with many findings** (R16): no flow, one link per finding.
16. **Rescan, same path on other lines** (R13): nothing is sent.
17. **Rescan, another path** (R12, R14): one comment; a second change on the same day waits and sends the latest.
    Switch off, finding closed, or ticket made before this version: nothing.
18. **A person edited the description** (R12): it is untouched.
19. **No access to the finding** (Permissions): the preview answers 404; the link in the ticket opens nothing.

## Permissions and isolation

- Who may do it: nobody new. The preview and the create keep their permissions and the data scope of the finding.
- Another organization: the flow is read with the organization of the finding; another one's has none.
- What could be abused: scanner text that acts in the ticket system (R10); a value that must not leave (R3, R10);
  a flood of comments after a scan (R13, R14). Whoever reads the ticket sees file names and messages without an
  account here, as with the location today.
- Audit: none new; the ticket link and its comments are recorded as today.

## Data

- Migration: one empty column on the ticket link for what the ticket last showed (a hash), with R12.
- Existing data: unchanged. Tickets created before have no hash and get no comment (R14).
- Size: at most 50 flows of 100 steps per finding are stored; two queries by finding, once per ticket.

## Interface

- Heading "Data flow"; roles "source", "passes through", "cleaned", "sink"; "4 more steps", "2 more data
  flows", "All steps in OpenCTEM: <link>".
- A new template filter `prefix` writes a text before a value only when there is one, so that a template can place
  the section without leaving an empty line. Saved templates do not use it and are not affected.
- The preview of the Create ticket dialog keeps its limit of 500 characters a field.

## Out of scope

- A new field in the ticket system.
- The flow in a workflow notification, an e-mail or an export.
- Translating the rest of the built-in ticket text.

## Open questions

| Question | Answer |
|---|---|
| Rewrite our section after a rescan? | No, a comment. See above. |

Two pull requests: the attributes and the section (R1 to R11, R15 to R18), then the comment (R12 to R14).

## Tests

| Requirement | Test |
|---|---|
| R1 to R3, R15 | `pkg/domain/ticketmap`, `internal/app/ticketmap` |
| R4 to R11 | `internal/app/ticketing` (section), `internal/app/jira`, `internal/app/ticketmap` |
| R16, R18 | `internal/app/ticketmap`, `internal/app/jira` |
| R17 | `tests/integration` `TestFindingDataFlows_TicketOfARuleInTheSameImport`, `TestFindingDataFlows_StoredBeforeTheFindingIsAnnounced` |
| R12 to R14 | with the second pull request |
