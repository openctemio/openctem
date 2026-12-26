# An exclusion that waits for approval is never shown as done

- Status: Building
- Design: [RFC-054](../rfcs/RFC-054-scope-model.md) (§7 approvals, §15 inventory triage)

## Problem

Where scan approval is Strict, or where a member does not see every asset an exclusion matches, a new exclusion waits
for somebody else to approve it. Until then it does nothing: scans can still reach the machine. The inventory answered
"1 exclusion added" all the same, so a person who had just protected a fragile machine believed it was protected. The
new-scan page did worse: it removed its warning about a sensor's own addresses as if they were left out. An exclusion
already on the list but lifted or ended was called "already excluded", which is just as untrue.

## Requirements

- **R1.** The answer to adding exclusions gives the status of each one, also of one that was on the list already. While
  at least one added exclusion waits, the answer says how many members can approve it, and their names to a caller who
  may see the organization's members. No email is returned.
- **R2.** The members counted hold the right to approve exclusions, see everything the exclusion matches, and are not
  the person who asked. For several exclusions the answer counts everybody who can approve at least one of them.
- **R3.** Every place that adds exclusions uses one notice. It calls something out of scope only when its exclusion is
  in effect. For one that waits it says that it is not in effect yet, that scans can still reach it until somebody
  approves, and who can approve.
- **R4.** One that is on the list but lifted, ended or refused is not called excluded: the notice says that it is not in
  effect and where to put it back into effect.
- **R5.** An asset also marked not ours one by one is left out by the scan gate from that moment, whatever its exclusion
  waits for. The notice says that instead of R3's sentence about scans.
- **R6.** The warning about a sensor's own addresses in a new scan stays until the exclusion is in effect.
- **R7.** No text promises that nothing reaches what is out of scope. It says that no new scan starts, and that one that is
  already running may still finish: queued jobs are checked again when a sensor takes them, running ones are not.
- **R8.** Whoever does not see every asset an entry reaches is told only of the approvers with access to all assets, for
  targets and exclusions, in the answer, the list and a reminder. The answer is the same when nothing matches, so it does
  not tell that a hidden asset exists. Others who can approve it still get the notice and can approve it.

## Acceptance scenarios

1. **A member asks** (R1, R2, R3)
   - Given scan approval is Strict, an owner and an administrator
   - When a member marks a machine "Do not scan"
   - Then the exclusion is pending, the answer names the owner and the administrator, and the notice says it is not in
     effect yet, that scans can still reach it, and who can approve
2. **An administrator asks** (R2)
   - Given the same organization
   - When the administrator adds an exclusion
   - Then only the owner is counted
3. **No right to see members** (R1)
   - When a person without that right asks
   - Then the answer holds the number and no names
4. **No approval needed** (R1, R3)
   - Given scan approval is Off
   - Then the exclusion is active, the answer has no approver, and the notice says it was added to out of scope
5. **On the list, not in effect** (R4)
   - Given a lifted exclusion
   - When a person adds the same name from the inventory
   - Then the notice says it is not in effect and points to the Scope page
6. **Not ours, waiting** (R5)
   - Given a person who may also decide ownership
   - When they mark a machine "Not ours" and its exclusion waits
   - Then the notice says no new active scan starts on it
7. **The new scan's warning** (R6)
   - Given a target range that covers a sensor's resolver
   - When its exclusion waits
   - Then the warning stays
8. **A hidden asset is not told** (R8)
   - Given a member who does not see an asset, an approver with limited access who does, and an entry for its exact name
   - When the member asks for it, reads it, lists it or sends a reminder
   - Then every answer equals the one for a name that matches nothing, and that approver can approve it

## Permissions and isolation

- Who may do it: unchanged, `attack_surface:scope:write`. Approving needs `attack_surface:scope:exclusions:approve`.
- Data scope: an exclusion that waits because its requester does not see everything it matches counts only people with
  access to all assets, so the number says nothing about assets the requester cannot see.
- Another organization: its members are never counted or named; the approvers are read for the caller's organization.
- What could be abused, and what stops it: names tell an insider whom to press for an approval. They go only to callers
  who may list the members anyway, and approving still needs that person's own session and re-authentication.
- Audit: unchanged, one event per exclusion.

## Data

- Migration: none.
- Size: one read of the approvers and of their data access per request that leaves something waiting, the same reads
  that already choose whom to notify, remembered for the request. At most 200 exclusions and 200 approvers.

## Interface

`approval` (`eligible_approver_count`, `eligible_approvers`) in the answers of `POST /scope/exclusions` and
`POST /scope/exclusions/bulk`; left out when nothing waits.

## Out of scope

- Whether marking "Not ours" one by one should itself need approval in Strict. It does not today.
- Stopping a job a sensor is already running: its own spec.
- The list of what waits and the dialog itself: the out-of-scope list has its own spec.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `routes`: `TestScopeExclusionAnswer_WhoCanApprove_DB` |
| R3 | web: `mark-out-of-scope-action.test.tsx`, `scope-exclusion-suggestions.test.tsx`, `edge-label.test.tsx` |
| R4, R5 | web: `mark-out-of-scope-action.test.tsx` |
| R6 | web: `targets-step.test.tsx` |
| R8 | `routes`: `TestScopeTargetFullAccessApproval_TellsNothing_DB`, `TestScopeApprovers_ReaderLearnsNothing_DB` |
| R7 | web: `edge-label.test.tsx`, `mark-out-of-scope-action.test.tsx` |
