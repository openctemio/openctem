# Putting an exclusion into effect asks about critical findings

- Status: Building
- Design: [RFC-054](../rfcs/RFC-054-scope-model.md) (§7 approvals), [out-of-scope.md](out-of-scope.md) (R17)

## Problem

An exclusion that says "Not ours" or "Retired" closes the open findings of what it matches. Adding one asks for a
confirmation when critical, P0 or known exploited findings would close, and says how many. Weeks can pass until such an
exclusion takes effect: somebody approves it, or puts back one that was lifted. New findings may have appeared by then,
and the person who decides does not see the number.

## Requirements

- **R1.** Putting back an exclusion that was lifted, putting one into effect that waits but needs no approval any more,
  and approving one ask like adding it: 409 `EXCLUSION_CLOSES_CRITICAL_FINDINGS` with `critical_findings`, until the
  request carries `confirm_critical`. A request without a body stays valid.
- **R2.** Nothing changes before the confirmation. The number is counted at that moment, among the assets the caller
  sees. Whoever may not change the exclusion is refused first and learns no number.
- **R3.** An exclusion that closes nothing (Do not scan, or one with an end date) and one already in effect do not ask.
- **R4.** The Scope page, its approvals, the "already on the list" notice and Undo show the number and a box. The button
  works once the box is ticked. Stopping there changes nothing and shows no error. When several are approved at once,
  each one that closes critical findings asks for itself.
- **R5.** An organization leaves Strict: what waited for approval takes effect, except an exclusion that would close
  critical, P0 or known exploited findings. That one stays waiting until a person confirms it (R1). The count covers the
  whole organization, as no person asks. When it fails or takes too long, the exclusion stays waiting; one that cannot be
  counted does not hold back the others.
- **R6.** Such an exclusion says why it still waits. A reader who does not see all it matches is told what they are told
  about a name that is no asset.
- **R7.** Whoever leaves Strict sees how many stay waiting, with a link. The administrators and the people who can approve
  exclusions get one notice for all of them, each only about those they can approve, and none from the hourly run.

## Acceptance scenarios

1. **Lifted** (R1, R2, R3)
   - Given a lifted "Not ours" exclusion and a critical finding that appeared since on what it matches
   - When a person puts it back
   - Then it is refused with 1, stays lifted, and takes effect with the confirmation; putting it back again asks nothing
2. **Waits, no approval needed any more** (R1)
3. **Approval** (R1): the approver is asked
4. **Not allowed** (R2)
   - When a member puts back an exclusion for an asset they do not see
   - Then the refusal names no findings
5. **Do not scan** (R3): it is put back at once
6. **On the page** (R4): the number, the box, stopping, Undo, and an approval
7. **Leaving Strict** (R5, R6, R7)
   - Given three waiting "Not ours" exclusions, two of which match an asset with a critical finding
   - When the owner leaves Strict
   - Then one takes effect, two stay waiting, the owner reads 2, and each person is told once
8. **The count fails** (R5): what could not be counted stays waiting, the others take effect

## Permissions and isolation

Unchanged: `attack_surface:scope:write` to put back, `attack_surface:scope:exclusions:approve` to approve somebody else's.
The count uses the caller's data scope and organization. The audit log keeps who put it into effect.

## Not in this spec

A platform administrator who ends an enforced Strict mode: the same exclusions stay waiting and say why, without a notice.

Rejecting assets as a rule in the review queue: the queue asks once, for the rule and the assets together.

## Test mapping

| Requirement | Test |
|---|---|
| R1, R2, R3 | `routes`: `TestScopeExclusionTakesEffect_AsksAboutCritical_DB` |
| R5, R6, R7 | `routes`: `TestScopeExclusionLeavingStrict_CriticalStaysWaiting_DB`; `scangov`: `TestSetMode_LeavingStrictSaysWhatStaysWaiting`; web: `scan-approval-settings.test.tsx` |
| R4 | web: `scope-change-access.test.tsx`, `scope-approvals-confirm.test.tsx` |
