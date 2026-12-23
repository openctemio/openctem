# Tell the other administrators when a destination changes

- Status: Agreed
- Design: none

## Problem

A notification channel, webhook or event-forwarding integration sends an organization's findings to an address. When one
administrator adds or changes that address, the others learn it only from the audit log. Solved when they are told at
once, without seeing any secret.

## Requirements

- **R1.** When such an integration is added, or its destination changes, every other active owner and administrator of the
  organization gets an in-app notice.
- **R2.** The notice says who, which integration and the new host. It never holds a full address, path, token, chat id or
  other credential; neither do the logs. Without a host (chat, recipients) it says that the destination changed.
- **R3.** An edit that keeps the destination (name, severities, template) sends nothing.
- **R4.** The notice does not depend on the channel that was changed.
- **R5.** A notice that fails never blocks the save. The failure is logged.
- **R6.** No approval or extra confirmation is added.
- **R7.** Several changes by one person within 10 minutes become one notice that names each integration and its last host.

## Acceptance scenarios

1. **New host** (R1, R2): given two administrators, when one points the webhook to hooks.example.com, then the other is
   told the name, the integration and hooks.example.com, and no path or token.
2. **Same host, new address** (R2): then told that the destination changed, with the host.
3. **Only the name changes** (R3): then nothing.
4. **The changed channel is broken** (R4): then the notice still arrives in-app.
5. **Notice fails** (R5): then the save stands.
6. **Many changes** (R7): given one person changes three integrations in 5 minutes, then the others get one notice with
   all three; a change by another person is its own notice.
7. **Who is not told**: the person who made the change, members, disabled or suspended administrators, and anyone in
   another organization.

## Permissions and isolation

- Who: changing an integration needs the same permission as today.
- What could be abused: many changes to bury the one that matters. They become one notice (R7), and each is audited.
- Audit: the existing entries for integrations.

## Data

No migration. In-app notices are kept as long as the others.

## Interface

English: "{who} changed where {integration} sends data: {host}". The notice links to the integrations page. No setting.

## Out of scope

- E-mail to the administrators, unless an existing helper already sends it.
- Source control and scanner connections.

## Open questions

| Question | Answer |
|---|---|
| Does adding a channel also notify? | Yes, it opens a new destination too |
| Ticketing (Jira, GitHub issues) too? | Yes, when the address changes to another host |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/app/integration`: `TestDestinationNotice_NotificationProviders` (Slack, Teams, webhook, Splunk, Telegram, e-mail: host shown, secret parts absent from the notice and the logs), `TestDestinationNotice_CreateAnnounces`, `TestDestinationNotice_Ticketing`, `TestNoticeHost`; `pkg/safetext`: `TestPlainHost`; `internal/app/tenant`: `TestNotifyIntegrationDestination_OthersOnly`, `_Variants`, `_CleansInput` |
| R1 (who is not told) | `internal/app/tenant`: `TestNotifyIntegrationDestination_OthersOnly` (the actor); `tests/integration` (real database): `TestIntegrationDestinationNotice_RecipientsRealDB` (member, viewer, suspended member, disabled account, another organization) |
| R3 | `TestDestinationNotice_NotificationProviders` (same URL again, name/severity/template edit, Splunk index edit, same Telegram chat, same relay and recipients), `TestDestinationNotice_Ticketing/a_name_edit` |
| R4 | `TestNotifyIntegrationDestination_OthersOnly` (delivered to each person in-app, audience user; the changed channel is never consulted) |
| R5 | `TestNotifyIntegrationDestination_BestEffort` (a refused notice, no administrator list, no notifier: no panic, the rest are told, no URL in the logs) |
| R6 | none: no approval or confirmation code was added |
| R7 | `internal/app/tenant`: `TestMergeDestinationNotice_*` (three integrations, same integration twice, added then changed, no-host entry, 25 become 20 plus "5 more", never over the size limit); `tests/integration` (real database): `TestIntegrationDestinationNotice_OneNoticePerPersonInTheWindow`, `_ReadOrOldNoticeIsNotExtended` (read, outside the window), `_OtherOrganizationNeverMerged`, `_ParallelChangesKeepEveryEntry`, `_TwentyFiveShowTwentyAndHowManyMore`, `_NoAddressPartInTheNotice`; web: `server-text.test.ts` digest rendering |
| R1, R2 (actor reaches the notice) | `internal/infra/http/handler`: `TestIntegrationUpdate_ActingUserReachesTheNotice` |
