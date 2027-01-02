# Checking whether keys found in source code still work

- Status: Building
- Design: none
- Delivers so far: the server groundwork and the organization's switch. No
  scan checks a key yet.

## Problem

A key found in source code may be dead or live. Knowing which changes what to
fix first, but finding out means using the key, which its issuer sees. The
organization has to choose that.

## Requirements

- R1. A verdict about a secret in an uploaded report is kept as the report's
  claim, never as a check the platform made.
- R2. Whether a secret finding pages people depends on the rule that found it,
  not on a verdict a report claims.
- R3. The organization's switch `check_leaked_keys` is off until changed.
- R4. Only the organization's owner changes it, with a recent second factor.
  Administrators, members, API keys and AI connections are refused.
- R5. Every change is audited as critical and the other owners and
  administrators are told. No key value is in the entry or the notice.
- R6. The server can forbid it for every organization and can never turn it on
  for one.
- R7. The console switch has read-only and forbidden states and asks before
  turning on. The console does not show it until a scan can check a key.

## Acceptance

| Requirement | Test |
|---|---|
| R1 | `TestUploadedVerdictIsNeverACheck` (`internal/app/ingest`) |
| R2 | `TestRefusedSecretStillPages` (`pkg/domain/cirun`), `internal/app/cirun/secret_exposure_test.go` |
| R3 | `TestKeyCheckDefaultsOff` (`internal/app/tenant`) |
| R4 | `TestKeyCheckOwnerOnly`, `TestKeyCheckNeedsStepUp` (`internal/infra/http/routes`) |
| R5 | `TestKeyCheckToggleAuditedAndOwnersTold` (`internal/app/tenant`) |
| R6 | `TestInstallForbidWins`, `TestInstallCannotEnableForTenant` (`internal/app/tenant`), `TestLeakedKeyCheckDisabledValue` (`internal/config`) |
| R7 | `web/src/features/credentials/components/__tests__/key-check-settings.test.tsx`, `key-check-hidden.test.tsx`, `TestSwitches_LeakedKeyCheckNotListedYet` |

## Security

Threat: someone without the owner's authority turns on a check that sends found
keys to their issuers, or the server operator does so for an organization. The
route keeps its owner and recent-second-factor gates, the server setting can
only forbid, and the tenant comes from the signed-in principal.

## Left out

Checking a key, showing a result, and which issuers are supported.
