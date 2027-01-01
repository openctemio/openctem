# Second person settings

- Status: Building (settings part; who may decide is unchanged)
- Design: research note 888, "one person decides"

## Problem

Whether a second person is asked for was decided in several places, with
different rules for loosening: some waited a day, some applied at once, and
some rules could not be switched at all. An organization could not see in one
place what needs a second person.

## Requirements

- **S1.** One read and one save,
  `GET`/`PATCH /api/v1/organization/settings/second-person`, over every matter:
  `fp_approval`, `accept_approval`, `asset_owner`, `ai_requests`,
  `verify_fix`, `bulk_limit`, `content_source`, `proof_to_close`,
  `scan_approval`, `high_risk_automation`, `content_install`.
  `proof_to_close` and `scan_approval` are read-only here.
  Test: `TestSecondPerson_StaleVersionUnknownAndReadOnlyKeys`.
- **S2.** A matter the platform does not enforce yet answers `wired: false`
  with a null value and cannot be changed, so no organization believes a rule
  is on. Test: `TestSecondPerson_UnwiredRuleIsNeitherOnNorOffAndCannotBeChanged`.
- **S3.** Turning on or raising applies at once and is for an owner or an
  administrator. Turning off or lowering is for an owner and waits 24 hours;
  saving again does not move the time, and "keep on" cancels it. This holds on
  the older endpoints too (finding approvals, closing, security, content
  settings).
  Tests: `TestSecondPersonSwitch_OnAtOnceOffAfterADay`,
  `TestSecondPersonSwitch_CancelAfterItsTimeKeepsItOff`,
  `TestSecondPersonSwitch_OffThatWasNeverOnNeedsNoWait`,
  `TestApprovalLevelSameLoweringKeepsItsTime`,
  `TestProofToCloseLoweringWaitsADay`,
  `TestHighRiskSecondApproverOffWaitsADay`,
  `TestSecondPerson_AdminTurnsOnOwnerTurnsOffAfterADay`,
  `TestSecondPerson_ProofToCloseLoweringIsOwnerOnlyAndWaits`.
- **S4.** A save is all or nothing, checked against the version read (409 when
  it moved), needs a recent sign-in, and is refused to API keys and AI
  applications. Tests: `TestSecondPerson_SaveIsAllOrNothing`,
  `TestStepUp_CriticalTierIsExactlyTheCore`,
  `TestStepUpRoutes_CoreRefusesAPIKey`, `TestEveryRouteHasAnAIAgentDecision`.
- **S5.** An unreadable setting is an error, never "off". An absent switch is
  off. Tests: `TestSecondPerson_UnreadableSettingsAreAnError`,
  `TestSecondPersonSectionKeepsAbsentAbsent`.
- **S6.** The organization comes from the session; another organization is
  never read or written.
  Test: `TestSecondPerson_AnotherOrganizationIsUntouched`.
- **S7.** Each change is one audit row of severity High. Owners,
  administrators and approvers are told when a turn-off is scheduled and when
  it takes effect. Test: `TestSecondPerson_ExistingSettingsOneWriteAndTheirAudit`.
- **S8.** Upgrade: an organization that saved an approval level other than off
  (a waiting lowering included) gets `asset_owner`, `ai_requests`,
  `verify_fix` and `bulk_limit` explicitly on; one with a content source that
  asks for review gets `content_source` on; others get nothing. Running the
  migration again changes nothing. Test: `TestSecondPersonSettingsMigration`.

## Out of scope

Who may decide a finding, the policy evaluator, the settings page, and the
content install request table.
