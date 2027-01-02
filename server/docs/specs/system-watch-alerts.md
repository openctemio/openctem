# System watch: tell people, and know that it arrived

- Status: Agreed
- Design: [RFC-114](../rfcs/RFC-114-system-page.md). The later work on incidents replaces the message handling here.

## Problem

The Health page shows a stopped service, offline sensors and a failed backup run, but the watch behind it only sends
messages about disk space, old backups and certificates. A message that the mail server refused counts as sent, and a
restart sends everything again. Solved when each fault of the page reaches an administrator once, and is tried again
until a channel accepted it.

## Requirements

- **R1.** The watch also tells about a service that does not answer (Redis, web app, gateway), all sensors offline, and a
  failed backup run, even when the newest backup is young.
- **R2.** A service must be down for 2 minutes. One failed probe sends nothing.
- **R3.** A message counts as sent when at least one channel (e-mail, webhook) accepted it. Otherwise the next run tries
  again. After one failure the run sends nothing more.
- **R4.** What was sent is remembered across a restart and by every replica. A standing fault is repeated after 24 hours,
  a worse level at once.
- **R5.** A check that gave a value before and gives none for 10 minutes is told as "could not check it". One that never
  gave a value writes one log line and sends nothing.
- **R6.** While the memory cannot be read or written, the watch goes on with its own copy.
- **R7.** A message and a log line hold no address, path or error text of a service.
- **R8.** Content packs in use whose stored files are gone are told as a warning with their number, never a name or an
  organization.

## Acceptance scenarios

1. **Web app stopped** (R1, R2): given the web app answers 502, when two runs 5 minutes apart see it, then one critical
   message is sent; when it recovers and stops again, then another.
2. **Failed run, young backup** (R1): given a success 2 hours ago and a last run that failed, then a warning is sent.
3. **Mail refused** (R3): given no channel accepts, when the next run finds one that does, then the message is sent once.
4. **Restart** (R4): given a message was sent, when the API restarts, then it is not sent again before 24 hours.
5. **Status file gone** (R5): given the backup age was read before, when the file is missing for 10 minutes, then a
   warning says that it could not be checked.
6. **File never there** (R5): then nothing is sent and one log line is written.

## Permissions and isolation

- Who: nobody new. The recipients are the active platform administrators and the webhook set in the console.
- What could be abused: a service that flaps to flood people. The 2 minutes and the 24 hours bound it.
- Audit: none, the watch changes nothing.

## Data

No migration. The platform setting `system_watch.state` holds the name of each check, when it left "ok" and the last
message. Nothing about people or organizations.

## Interface

No new page or setting. The subjects are "Service web: does not answer", "Sensors: every sensor is offline", "Database
backup: the last run failed" and "...: could not check it, the check gives no value".

## Out of scope

- A stopped database: the watch keeps its lease and memory there, so it cannot run. The host monitor of the
  installation kit reports it.
- "Back to normal" messages, retries with growing pauses and one retry for each channel.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `internal/app/systemstatus`: `TestWatcherTellsAboutAStoppedService`, `TestWatcherIgnoresOneFailedProbe`, `TestWatcherTellsWhenEverySensorIsOffline`, `TestWatcherTellsAboutAFailedBackupRun` |
| R3 | `TestWatcherTriesAgainWhenNothingWasDelivered`, `TestWatcherStopsAfterAFailedDelivery`; `internal/app/adminnotice`: `TestChannelsOutcome`; `internal/app/platformalert`: `TestDeliverAdminsReturnsTheOutcome`; `internal/server`: `TestSystemMailerDeliverAdmins`, `TestAdminDelivererWithoutChannels` |
| R4, R6 | `TestWatcherRemembersAcrossARestart`, `TestWatcherWorksWhileItsMemoryCannotBeStored`; `internal/app/adminnotice`: `TestMemory` |
| R5, R7 | `TestWatcherTellsWhenACheckStopsBeingReadable`, `TestWatcherLogsACheckThatNeverWorked`, `TestWatcherTellsAboutAStoppedService` |
| R8 | `TestCollectContentPacks`, `TestWatcherTellsAboutContentPacksWithoutFiles` |
