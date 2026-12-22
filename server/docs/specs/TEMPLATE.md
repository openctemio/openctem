# <Feature name>

- Status: Draft | Agreed | Building | Shipped in vX.Y.Z
- Design: <link to the RFC, or none>

## Problem

Who has the problem, what they cannot do today, and how we will know that it is
solved. A few sentences.

## Requirements

Each one can be checked with a yes or a no.

- **R1.** <The product must ...>
- **R2.** <...>

## Acceptance scenarios

Cover the normal case, the refusals and the edge cases.

1. **<Name>** (R1)
   - Given <the starting state>
   - When <what a person or a system does>
   - Then <what they see, and what is stored>

## Permissions and isolation

- Who may do it: <permission, module, role>
- Data scope: <what a person with a limited scope sees>
- Another organization: <the answer it gets, usually 404>
- What could be abused, and what stops it: <threat model>
- Audit: <the events recorded>

## Data

- Migration: <none, or what it adds, and its effect on a large table>
- Existing data: <unchanged, or what changes and how to undo it>
- Size: <largest expected volume and the cost of the main queries>

## Interface

Pages, wording in English (the Vietnamese ships with the web change, since
`server/docs` is English only), API and settings with their defaults.
A new rule that blocks people is off by default.

## Out of scope

- <What this spec leaves out on purpose>

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R1 | <package and test name> |
