# Feed relay: one step

- Status: Building
- Design: [RFC-142](../rfcs/RFC-142-feed-relay.md)

## Problem

A platform without internet needs another machine to fetch the threat feeds.
After the command for that machine is run, an administrator still has to find
the setting and turn relay mode on, and the console does not say what is
happening meanwhile. Solved when the data arrives with no console step and the
status names what is going on.

## Requirements

- **R1.** Direct delivery switches to relay, once, only when a relay added
  with a token issued on the platform host can take over, the feed cannot be
  reached, and no administrator chose direct after that token was issued. For
  a feed that worked before, an error answer (`http_status`) does not count.
- **R2.** A file that was fetched and refused never switches. Relay never
  switches back by itself. An administrator's concurrent save wins.
- **R3.** A switch writes a critical audit row and tells the administrators.
- **R4.** A relay token does not move an installation that already imported
  the feed into relay mode.
- **R5.** A relay that is coming up is served within seconds. Until an import
  works it is tried every two minutes: by relay for as long as it takes,
  directly during the first hour of failing, then every 20 minutes. A change
  of the delivery setting makes the next import due at once, and the status
  shows the time the importer keeps.
- **R6.** The administrator status holds one state, the first match of the
  RFC's list, with its reason, sensor, progress and next try.
- **R7.** The status names shared sensors only and holds no key.

## Acceptance scenarios

1. **Host relay takes over** (R1, R3): direct never worked, the relay from the
   host command is online. One switch, one audit row.
2. **Refused data** (R2): the last error is a bad signature. Nothing changes.
3. **Administrator chose direct** (R1): after the token. Nothing changes.
4. **Working install** (R4): a new token leaves direct delivery on.
5. **Relay cannot reach the feed** (R6): the state says so and names it.
6. **Organization sensor** (R7): never offered, named or designated.

## Permissions and isolation

- Who may do it: the status route keeps its right (any administrator); the
  change route keeps super administrator with a recent second factor. The
  switch needs a relay token, which only the platform host can issue.
- Another organization: relaying stays limited to shared sensors.
- What could be abused, and what stops it: a sensor cannot cause the switch
  (no recorded token, none issued by a sensor); an attacker who blocks the
  platform's way out moves it to a relay, whose files are still verified
  against the pinned root.
- Audit: `platform.feed_delivery_auto_relay`.

## Data

- Migration: none. The feed delivery setting gains optional fields.
- Existing data: unchanged. Relays added earlier have no recorded origin.

## Interface

Additive fields on `GET /api/v1/admin/settings/feed-relay`. New setting
`OPENCTEM_INSTALL_KIND` (`compose` or `kit`; unset shows both commands).

## Out of scope

- The console card, and one command that runs the test first.
- The reason "the platform is too old for this relay".

## Tests

| Requirement | Test |
|---|---|
| R1 | feedrelay `TestSwitchesToTheHostRelayOnce`, `TestAFeedThatWorkedSwitchesAfterSixHours`, `TestAdministratorChoiceAfterTheTokenIsKept`, `TestNoSwitchWithoutARecordedOrigin`, `TestNoSwitchToARelayThatCannotTakeOver` |
| R2 | feedrelay `TestOnlyAFailureToReachTheFeedSwitches`, `TestRelayModeIsNeverSwitchedBack`, `TestAConcurrentSaveWinsOverTheSwitch` |
| R3 | feedrelay `TestSwitchesToTheHostRelayOnce` |
| R4 | feedrelay `TestRegisterRelayTokenSeedsOnlyANewInstall` |
| R5 | feedrelay `TestShortWaitsForARelayThatIsComingUp`, controller `TestImportDue` |
| R6 | feedrelay `TestStateOfFirstMatchWins`, `TestStateNamesWhyAHostRelayCannotBeUsed`, `TestStateFromTokensAndSensors`, `TestStateRelayWithoutInternet`, `TestStateIsAbsentWithoutTheFeed`, vulnfeed `TestDeliveryProgressAndPublishedAt` |
| R7 | feedrelay `TestStateNeverNamesAnOrganizationSensor`, routes `TestFeedRelayRoutes` |
