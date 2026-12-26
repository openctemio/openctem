# Who may change an exclusion of a name with addresses

- Status: Building
- Design: docs/architecture/authorization-matrix.md, "Scope exclusions"; docs/how-to/mark-out-of-scope.md, section 2

## Problem

An exclusion of one exact name also leaves out the dedicated addresses the
inventory records for that name. A member who sees only part of the assets may
change an exclusion when they see every asset it leaves out. The assets on those
addresses are not counted yet. It is solved when they are.

## Requirements

- **R1.** What an exclusion of one exact name leaves out includes the assets on
  each dedicated address recorded for the name: the address itself, and a
  service or URL on it.
- **R2.** A member who does not see one of these assets cannot change, activate,
  approve, reject, lift or delete the exclusion. The answer is the one for any
  entry that needs access to all assets. It names no asset and no address.
- **R3.** `change_access` in the list says the same as the change itself.
- **R4.** A permanent Not ours or Retired exclusion that such a member adds waits
  for approval, and the preview says so. One that only stops scans, or that ends
  on a date, takes effect at once.
- **R5.** What the exclusion does not leave out does not count: other names on
  the address, assets on a shared front end, and an address without an asset.
- **R6.** Scope targets are not affected: a target of a name does not cover its
  addresses.
- **R7.** When the addresses cannot be read, a member with limited access changes
  nothing. A person with access to all assets is not affected.
- **R8.** The person who asks is told that the exclusion also covers an address
  they cannot see, without the address or the asset. Nobody else is told, and
  nothing is said when they do not see the name itself or when nothing has it.
- **R9.** While an exclusion they asked for waits, they can take it back, and do
  nothing else with it. It leaves an audit entry, and the approvers no longer
  see it. One that is or was in effect, or another person's, stays as it is.
- **R10.** The number of database reads for a list does not grow with its entries.

## Acceptance scenarios

1. **A hidden asset on the address** (R1, R2, R3)
   - Given a member who sees `web.example.com` and an exclusion of that name
   - And the name has a dedicated address, recorded as a link, as an address of
     the asset, or in its properties
   - And an asset on that address they do not see: the address, a service or a URL
   - When they change the exclusion in any way
   - Then the answer is 403 `SCOPE_ENTRY_NEEDS_FULL_ACCESS`, and nothing changes
   - And the list says `change_access: none`
   - And a person with access to all assets can lift it.
2. **They see the asset on the address** (R1)
   - Then they change the exclusion as before, and none they add waits.
3. **Nothing hidden is left out** (R5)
   - Given that only another name on the address is hidden, or the address is a
     shared front end, or no asset has the address
   - Then they change the exclusion as before, and none they add waits.
4. **One that closes findings** (R4)
   - Given scenario 1 without the exclusion
   - When they mark the name Not ours for good
   - Then the preview says it would wait, and it waits for approval
   - And they read that it also covers an address they cannot see
   - And they can remove their request.
5. **A target** (R6)
   - Given a scope target of the same name
   - Then they change it as before.
6. **The addresses cannot be read** (R7)
   - Then their change fails and the exclusion stays in effect, and a person with
     access to all assets can still lift it.
7. **A long list** (R10)
   - Given lists of 5 and of 50 such exclusions
   - Then both take the same number of reads.
8. **Taken back while it is approved** (R9)
   - Given an exclusion they asked for that waits
   - When they take it back and another person approves it at the same moment
   - Then the removal is refused with 409 `SCOPE_ENTRY_CHANGED`, and the exclusion
     stays in effect
   - And they cannot take it back any more.

## Out of scope

- Which addresses an exclusion leaves out. That does not change.
- Exclusions already in effect. They stay as they are.
