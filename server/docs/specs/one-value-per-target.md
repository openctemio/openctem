# A target is always one value

- Status: Building
- Design: [One value per target](../architecture/active-probe-gate.md#one-value-per-target)

## Problem

A scan target is one address, range, name or URL. A typed list, an imported
file or an asset name can hold text that is not: two entries on one line, a
note after a range, a URL with a comma in its path. The person should get
one clear answer for each, and the checks, the approval and the sensor
should all read the same text.

## Requirements

- **R1.** A comma or a space in the path or query of a URL is sent
  percent-encoded; the page asked for stays the same.
- **R2.** A target with a comma, space or control character in its host or
  port (or anywhere, when it is no URL) is refused with a plain message.
  Encoded and other scripts' forms count.
- **R3.** This holds for every way in: typed targets, imports, the API,
  asset names, what an earlier step found, probes and retests.
- **R4.** Exclusions, ownership, data scope, zones and approval rules read
  exactly the text that is sent.
- **R5.** The name of a repository, an image or a cloud account may hold any
  text; only tools that take no network target get it.
- **R6.** A job queued before the update loses such targets when a sensor
  takes it. A job left with none fails and its run says why.
- **R8.** A job whose targets cannot be read is not stored, and one already
  queued is not handed out.
- **R7.** One function and one test table hold the rule.

## Acceptance scenarios

1. **A comma in a path** (R1, R4)
   - Given a scan of `https://app.example.com/a,b`
   - When it is saved and run
   - Then the scan, the approval request and the job name `https://app.example.com/a%2Cb`
2. **Two targets in one entry** (R2)
   - Given `203.0.113.5,203.0.113.6` typed as one target
   - When the scan is saved
   - Then it is refused: "write one target per entry"
3. **An asset name that is not one target** (R3, R5)
   - Given a group with a host named `office network` and a repository named `payments, core`
   - When a port scan and a code scan run on it
   - Then the port scan lists the host under "Not one target", and the code scan reads the repository
4. **An earlier step** (R3)
   - Given a crawl that returns a link with a comma
   - When the next step takes it
   - Then it gets one URL
5. **A queued job** (R6)
   - Given a job queued before the update whose only target is refused
   - When a sensor takes it
   - Then the task fails with `TARGET_NOT_ONE_VALUE` and the run asks to run the scan again

6. **A tool for cloud accounts** (R5)
   - Given a tool of the organization that declares only `cloud_account`, and an account named `Prod account`
   - When a scan runs it
   - Then the account is sent; a tool that also takes hosts does not get it
7. **Targets that cannot be read** (R8)
   - Given a job whose `targets` is one text instead of a list
   - When it is stored, or a sensor takes it
   - Then it is refused with `TARGET_NOT_ONE_VALUE` and not handed out

## Permissions and isolation

- Who may do it: unchanged
- Data scope: unchanged; the checks read the text that is sent
- Another organization: unchanged
- Audit: unchanged; a job narrowed at claim records its event

## Data

- Migration: none
- Existing data: saved scans keep their text; it is written in the form above at each run

## Interface

"Write one target per entry: an address, range, name or URL, without a comma
or a space in its host or port." on the scan form, the scope check and the
run page. No setting.

## Out of scope

- Splitting a line into several targets for the person

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R7 | `TestOf_SharedTable`, `FuzzOf` |
| R1, R2 | `TestValidateTargets_KeepsOneValue` |
| R3 | `TestResolveScanTargets_EveryTargetIsOneValue`, `TestFilterStepTargets_EveryTargetIsOneValue`, `TestHopTargetKey_OneValue`, `TestDeriveCandidates_OneValue`, `TestCommandTargets_OneValue`, `TestCommandDispatcher_TargetIsOneValue`, `TestWebJobGuard_TargetIsOneValue`, `TestAsSent_GivesTheCallersSpellingBack` |
| R4 | `TestGovernanceSubjectOf_SeesTheTextThatIsSent`, `TestResolveDispatchTargets_RefusesWhatIsNotOneValue` |
| R8 | `TestWebJobGuard_UnreadableTargetsAreRefused`, `TestScopeRecheck_UnreadableTargetsAreNotHandedOut` |
| R5 | `TestEveryTargetIsOneValue_OnlyForNetworkTools`, `TestResolveScanTargets_EveryTargetIsOneValue`, `TestFilterKinds_NotOneTarget` |
| R6 | `TestScopeRecheck_NotOneTargetIsSaidInItsOwnWords`, `run-timeline.test.tsx` |
