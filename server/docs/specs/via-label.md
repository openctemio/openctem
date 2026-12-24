# The label "person via AI agent"

- Status: Building
- Design: [via-label.md](../architecture/via-label.md)

## Problem

An AI application a person connected acts in that person's name. A comment and an approval request name the application;
a status change, a task, a retest, a scan run, a notification and an audit entry each differ or show nothing. Solved when
no action of an AI agent exists without the same label: which agent, and for whom.

## Requirements

- **R1.** Every record an AI agent creates, and every change it makes, carries one label: finding timeline, status, severity,
  comment, approval request, retest, remediation task and its history, scan run, notification and audit entry.
- **R2.** The label says which agent it was and for whom: "Example Person via Desk Assistant (assistant.example)". An
  application that nobody else vouches for shows "not verified".
- **R3.** The server takes it from the credential. No tool, header, field or text from the agent can set or change it.
- **R4.** Nobody can remove or change it through the product: not the person, not an administrator, not a later edit.
- **R5.** It keeps the agent's name of that moment. Disconnecting, renaming or deleting the agent, or deleting the person's
  account, never turns the action into an unlabeled one. A deleted person shows as "former member".
- **R6.** If the label cannot be written, the change does not happen.
- **R7.** An action by API key names the key, also when the work is done after the request, such as an import.
- **R8.** The label also holds for rows written by database functions and triggers.
- **R9.** The API returns the label with the record. If the labels cannot be read, the answer is an error that says so, never the
  records without them.
- **R10.** A finding, a remediation task and a campaign show the agents that worked on them. Lists can be filtered by agent.
- **R11.** The client of a pentest campaign does not see agent names, unless the organization turns that on.

## Acceptance scenarios

1. **Person beside agent** (R1, R2)
   - Given a person and their connected application both work on a finding
   - Then the application's entries carry the label and the person's do not
2. **Forging** (R3)
   - When an agent sends a label, another name or "changed by the person" in arguments, headers or text
   - Then the stored label is unchanged
3. **Removing** (R4)
   - When SQL run as the application changes or clears a label
   - Then the database refuses
4. **Forgotten code path** (R6, R8)
   - Given code, a database function or a trigger that knows nothing of labels
   - When an agent's action reaches it
   - Then the row is labeled, or the change is refused; never written without a label
5. **Another organization** (R2)
   - When a row of one organization is given a label of another
   - Then the database refuses
6. **Deleted account** (R5)
   - Then the label keeps the agent and shows no person
7. **Import by key** (R7)
   - Given an upload sent with an API key and processed later
   - Then its changes and its audit entry name the key
8. **Audit chain** (R1)
   - Given labeled and unlabeled entries in one chain
   - Then the chain verifies, and the label is part of what is verified

## Permissions and isolation

- Reading a label needs what reading the record needs. No new permission.
- A row and its label belong to the same organization; the database enforces it.
- Audit: the label is in the entry's metadata, covered by the chain.

## Data

- Migration: one new table, an empty column on 12 tables, partial indexes. No existing row changes.
- Rows written before the upgrade have no label.

## Out of scope

- Text a person copied from an AI tool themselves: the platform cannot know.
- What an agent may do.

## Tests

| Requirement | Test |
|---|---|
| R1, R8 | `internal/infra/postgres`: `TestViaLabel_EveryWritePathIsLabeled`, `TestViaLabel_CoversRowsWrittenByDatabaseTriggers`, `TestViaLabel_WritesThatReturnRows`, `TestViaLabel_RealPathsThatReturnRows` |
| R2, R3 | `internal/infra/http/middleware`: `TestViaLabel_FromTheConnection`, `TestViaLabel_FromTheAPIKey` |
| R4, R5 | `internal/infra/postgres`: `TestViaLabel_CannotBeForgedOrRemoved` |
| R6 | `internal/infra/postgres`: `TestViaLabel_UnlabelableWriteIsRefused`, `TestViaLabel_NoQueryWritesOutsideATransaction`, `TestViaLabel_NoWriteGoesAroundTheLabel`, `TestViaLabel_GuardFollowsTheSchema` |
| R7 | `internal/app/findingimport`: `TestWithUploadLabel`; `internal/app/ingest`: `TestIngestAuditLogKeepsTheLabel` |
| R1 (audit) | `internal/app/audit`: `TestDBChain_LabeledEntriesVerify` |
| R9 | `internal/infra/http/handler`: `TestVia_EveryLabeledRecordShowsIt`, `TestAttachVias`, `TestListActivities_ShowsTheLabel`, `TestScanApproval_NamesWhoAsked`, `TestSeverityRequest_NamesWhoAsked` |
| R10 | `internal/infra/postgres`: `TestViaFilter_EveryList`, `TestViaLabelReader_Contributors`; `internal/infra/http/handler`: `TestFindingExport_NamesTheContributors` |
| R11 | `internal/infra/postgres`: `TestViaLabelReader_HidesTheLabelFromACampaignClient`, `TestViaFilter_TellsACampaignClientNothing` |
