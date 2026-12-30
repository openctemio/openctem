# A fix is verified by another person

- Status: Agreed
- Design: none

## Problem

"Verified" means that someone other than the fixer checked. Solved when the word
means the same everywhere, the default setting blocks nobody from closing, and an
organization can ask for a second person on every fix.

"The fixer" below is the last person who marked the fix applied since the
finding was last reopened from a close. Taking the claim back does not change
who that is.

## Requirements

- **R1.** "Verified" always means a second person. The fixer never verifies their
  own fix, at any severity or setting: not by id, by filter or with the single
  finding's Verify. When nobody else can verify, Verify offers the normal close
  with a note instead.
- **R2.** A close is recorded as a security review only when someone other than
  the fixer completed the checklist or closed the finding.
- **R3.** A fixer who closes alone is recorded and shown as "Closed by the person
  who fixed it": on the finding, in the audit log and in reports.
- **R4.** "Proof needed to close" decides what blocks. At "none", the default,
  nothing new blocks, whatever the severity.
- **R5.** At "critical" and "high", the fixer does not close a finding of the
  severities the level names alone: someone else completed its checklist, someone
  else closes it, or a retest confirmed the fix.
- **R6.** A new level, "every finding", is "high" plus the same rule for medium
  and low. Someone else closes those with a note.
- **R7.** The rules hold on every route that closes on a person's word: verify,
  status (one, many, by filter) and a VEX "fixed" statement. A statement leaves
  the findings its author may not close open, and closes the rest.
- **R8.** Someone can verify a finding when they are an active, unexpired member
  with an active account, are an owner or administrator or hold
  `findings:verify` through a role or a team, and can open that finding. If this
  cannot be read, someone else is assumed.
- **R9.** R5 and R6 do not apply to the fixer when nobody else can verify the
  finding, or when a retest confirmed the fix.
- **R10.** Nothing gets weaker. These stay: Verify by id needs a complete
  checklist at every severity; the person who closed a finding does not mark it
  verified; at "critical" and above, a critical finding's checklist is not the
  closer's own, also when only one person can verify; a setting that cannot be
  read asks for the most proof.
- **R11.** The security overview may recommend "critical" to an organization at
  "none". It never changes the level.

## Acceptance scenarios

1. **None** (R1, R3, R4)
   - Given the level is "none" and Lan marked a critical finding's fix applied
   - When she uses Verify, on each route, it is refused and the finding stays open
   - When she closes it with a note, it closes as "Closed by the person who fixed
     it", there and in the audit log and reports
2. **High** (R2, R5, R7)
   - Given the level is "high" and Lan completed a high finding's checklist
   - When she closes it, on each route, it stays open and the answer says someone
     else is needed
   - When Minh closes it, or completes the checklist and she closes it, it closes
3. **Every finding** (R6)
   - When Lan closes a low finding, or takes the claim back and then closes it,
     it is refused; Minh closes it with a note
4. **Working alone** (R1, R9, R10)
   - Given Lan is the only person who can verify and the level is "high"
   - When she closes a high finding with its checklist, it closes, recorded as in
     R3
   - And a critical one is still refused without a retest
5. **Who counts** (R8)
   - Given the only other verifier cannot open the finding, is suspended, or left
   - Then Lan is the only one
   - And someone who holds `findings:verify` only through a team counts
6. **Someone else's claim** (R1)
   - Given Lan's claim was rejected and Minh fixed it
   - Then Lan can verify it
7. **Another organization** (R7, R8)
   - Then its findings answer 404 and its members are not counted

## Permissions and isolation

- Routes keep their permissions. Raising the level applies at once; lowering it
  needs a recent sign-in.
- Abuse: a fixer who asks a colleague to complete the checklist unread is not
  stopped, but both names are on the record.
- Audit: the level before and after; each close with who fixed
  and who closed it.

## Data

- Migration: one more allowed value for how a finding was closed. Existing
  closes keep their record, and every organization keeps its level.
- Changelog: names R8, because an organization at "critical" or above can see more
  findings wait for a second person.
- Cost of a bulk of 1,000: one query for the fixers, two for who can verify, then
  a few per verifier, each covering all findings at once. It stops when every
  finding has another verifier, usually at the first owner. The measured plan
  goes in the pull request.

## Interface

- "Proof needed to close" gets the level "Every finding", with the hint
  "Someone other than the person who fixed it closes it", in English and Vietnamese.
- The close reads "Closed by the person who fixed it".

## Out of scope

- Closing through a full-coverage import: the uploaded scan is the evidence,
  whoever uploads it.
- Someone who never marked the fix applied and closes a finding directly.
- The limit on automatic retests after a claim.

## Open questions

| Question | Answer |
|---|---|
| Q1. Does the rule for the fixer block at "none"? | No. The organization's own setting decides; at "none" only the record changes (R3, R4). |
| Q2. Is the fixer's checklist and someone else's close enough? | Yes, two people were involved (R5). |
| Q3. A separate switch for every fix? | No. It is one more level of the existing setting (R6). |

## Tests

| Requirement | Test |
|---|---|
| R1 to R11 | one per scenario above on every route of R7, named when written; R10 and R11 by their own cases |
