# Optional second approval for private networks and platform roles

- Status: Agreed
- Design: [RFC-022, four-eyes approvals](../rfcs/RFC-022-platform-admin-console.md#revision-24-four-eyes-approvals)

## Problem

Some console changes already need a second platform owner. Installations with several owners want the same rule for two
more: opening a private network range to every organization's connections, and giving an administrator a platform role.
Installations with one owner, or that prefer speed, must not notice a difference. Solved when an installation can turn
the rule on, nobody is blocked by the upgrade, and the other administrators always learn about both changes.

## Requirements

- **R1.** One installation setting covers both actions. It is off after an install and after an upgrade.
- **R2.** While it is on, a saved range that opens at least one address that is closed now needs another platform owner's
  approval. A range that lies inside the open ranges (one of them, or several together, the server's own included) opens
  nothing and needs none. Widening an open range needs approval for the part it adds. The approval names the new, wider
  range and the approver sees which of it is open already; it covers exactly that list of ranges.
- **R3.** While it is on, giving a platform role needs another platform owner's approval of exactly that administrator
  and role. Moving an administrator from one platform role to another counts as giving the new role, unless the new role
  allows strictly less than what the person's roles allow at that moment.
- **R4.** Closing or narrowing a range, editing a note and taking a role away never need an approval.
- **R5.** Turning the setting on is refused while no other platform owner can approve.
- **R6.** Turning the setting off always needs another platform owner's approval. If no other owner can approve any
  more, the existing single-owner rule applies: it runs alone, is audited and announced.
- **R7.** Whatever the setting, both changes are announced to the other platform administrators: who, what (the ranges,
  or the person and role) and the reason.
- **R8.** If the setting cannot be read, it counts as on. With only one platform owner the single-owner rule applies
  there too, so an unreadable setting never locks an installation out.
- **R9.** Every action that needs an approval today still needs one. The only change to them is R10, which is stricter.
- **R10.** An approval counts only while both the requester and the approver are active platform owners at the moment it is
  spent. As today it is valid for 24 hours from the request and for one use. This applies to every protected action and is
  stricter than before.

## Acceptance scenarios

1. **Default** (R1, R7, R9)
   - Given an upgraded installation with two owners and nothing stored
   - When an owner opens 10.9.0.0/16, and gives a role
   - Then both work at once, and the other administrators are told the range and the role
2. **Range needs approval** (R2)
   - Given the setting is on
   - When an owner opens 10.9.0.0/16
   - Then the answer is 428 with the action and target, nothing is opened, and it works once after another owner approves
3. **Approval covers only what was asked** (R2, R3)
   - Given an approval for 10.9.0.0/16, or for role support to person A
   - When the owner opens 10.9.0.0/16 and 10.8.0.0/16, or gives the role to person B
   - Then the answer is 428 and nothing changes
4. **Range inside an open one** (R2)
   - Given it is on and 10.9.0.0/16 is open, when an owner adds 10.9.4.0/24, then it is saved without an approval
   - Given 10.9.0.0/25 and 10.9.0.128/25 are open, when an owner saves 10.9.0.0/24, then it needs none either
5. **Widening an open range** (R2)
   - Given it is on and 10.9.4.0/24 is open, when an owner saves 10.9.0.0/16, then 428 for 10.9.0.0/16; until it is
     approved 10.9.4.0/24 stays open and the rest of 10.9.0.0/16 stays closed
6. **Moving between roles** (R3)
   - Given a person holds role A, when an owner gives role B that allows something A does not, then 428
   - Given role B allows strictly less than what the person holds, when it is given, then it works at once
7. **Lapsed approval** (R10)
   - Given an approved request, when 24 hours pass, or the requester or the approver stops being an active platform
     owner, then the action answers 428 again
8. **Removed and restored** (R10)
   - Given an approved request whose approver is deactivated, when the action is tried, then 428 and the approval stays
     unspent
   - Given another owner reactivates that person within the 24 hours, which is a protected action itself and needed its
     own approval, when the action is tried again, then the first approval works, once
   - Given only the requester is left as owner, then the single-owner rule applies to restoring the approver and to the
     action itself, so restoring somebody gives the requester nothing extra
9. **Spent, or approved by the requester** (R2, R3)
   - A used approval does not work again, and nobody approves their own request
10. **Closing** (R4)
   - Given the setting is on, when an owner closes a range or takes a role away, then it works at once
11. **Turning on alone** (R5)
   - Given one owner (emergency access accounts do not count), when they turn it on, then 409 with the reason
12. **Turning off** (R6)
   - Given it is on and two owners, when one turns it off, then 428 until the other approves
   - Given only one owner is left, when they turn it off, then it works, is audited and announced
13. **Unreadable setting** (R8)
   - Given the setting cannot be read and two owners, when one opens a range, then the approval is asked for
   - Given the setting cannot be read and one owner, when they open a range, then it works, is audited and announced
14. **Refusals**
   - A read-only administrator gets 403 on the change; an organization's token gets 401; no reason gets 400 before any
     approval is asked

## Permissions and isolation

- Who may do it: platform owner, with a fresh code and a reason. Any administrator may read the setting.
- Data scope and other organizations: not applicable, console only.
- What could be abused, and what stops it: one taken-over owner session turns the rule off first. R6 stops that.
  Removing the other owners first already needs an approval today.
- Audit: a critical entry for each change of the setting, with old and new value; the existing entries for ranges, roles
  and approvals.

## Data

- Migration: none. One row in `platform_settings`, only after the first change.
- Existing data: open ranges and given roles stay.

## Interface

- `GET` and `PUT /api/v1/admin/settings/second-approval` with `enabled`, `reason`, `version`.
- Console, Security > Approvals: one switch, "Networks and roles too". Off by default. Disabled with "Add another platform owner first" when no one else can approve. The list of covered actions shows the two only while it is on.

## Out of scope

- Making any existing approval optional.
- A separate switch per action, and approvals inside an organization.
- The `bootstrap-admin` commands. They need shell access to the server, are not held for a second approval, and are
  recorded in the audit log and announced to the other administrators (by e-mail, when platform e-mail is set up).

## Open questions

| Question | Answer |
|---|---|
| One switch or two? | One, for both actions |

## Tests

| Requirement | Test |
|---|---|
| R1 | `TestSecondApproval_OffByDefault_DB` (routes), `TestDefaultOffAndChange` (secondapprovalpolicy) |
| R2 | `TestCheckUpdate_OpensOnlyWhatIsClosed`, `TestCheckUpdate_WideRangeIsNotEnumerated`, `TestDescribeOpening` (privatedestinations); `TestSecondApproval_Ranges_DB` (routes) |
| R3 | `TestCheckAssign_NeedsApprovalUnlessStrictlyLess`, `TestCheckAssign_Refusals` (platformrole); `TestSecondApproval_Roles_DB` (routes) |
| R4 | `TestSecondApproval_Ranges_DB` (closing, narrowing), `TestSecondApproval_Roles_DB` (taking away), `TestSecondApproval_OffByDefault_DB` |
| R5 | `TestSecondApproval_Setting_DB`; `is disabled with a hint while no other platform owner can approve` (console) |
| R6 | `TestSecondApproval_Setting_DB` (asks, approved, saving off over off, one owner left); `turning it off says the other owner must approve` (console) |
| R7 | `TestSecondApproval_OffByDefault_DB`, `TestUpdate_NoticeNamesTheRanges` (privatedestinations), `TestRecorderNoticeLines` (consolesetting), `TestAssignRules` (platformrole) |
| R8 | `TestSecondApproval_Unreadable_DB` (two owners, one owner), `TestUnreadableAsks`, `TestRequiredIgnoresCache` (secondapprovalpolicy) |
| R9 | `TestFourEyesApprovals_DB` and the other existing approval tests, unchanged; `TestSecondApproval_OffByDefault_DB` (no gate ran) |
| R10 | `TestApprovalLapsesWhenAnOwnerIsGone_DB` (adminapproval); `TestApproval_RemovedAndRestored_DB` (routes) |
