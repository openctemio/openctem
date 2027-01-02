# Scan from outside: setup and pairing

- Status: Building
- Design: [RFC-159](../rfcs/RFC-159-external-asm-pull-sync.md), [external-asm-sync.md](../architecture/external-asm-sync.md)

## Problem

A person who wants their public names scanned from outside creates a link and gets a command that does not start a
working outside sensor, cannot tell which sensor inside can carry the results, and is shown the digits they are meant
to compare. It is solved when the returned commands start a working outside sensor on a clean host for each way the
results can travel, and approval proves that the person read the digits on that host.

## Requirements

- **R1.** The start command ends in `edge run`, keeps the container read-only with a writable temporary folder, mounts
  what the chosen way needs, names the mailbox, and applies the system call filter shipped inside the same image.
- **R2.** The sensors inside that can carry results are listed; for each other one, what it misses is named.
- **R3.** The server returns the commands for the chosen way (bucket, private tunnel, public address, folder): first
  the inside host's, then the outside host's. The pairing code stands on no command line. Mailbox secrets are typed on
  the hosts.
- **R4.** The public address needs the addresses that may connect.
- **R5.** A person approves by typing the 12 digits the outside host printed. The server does not return them. Wrong
  digits are refused and recorded; after five wrong tries the pairing ends and its keys are wiped.

## Acceptance scenarios

1. **Start command** (R1, R3)
   - Given a link is created for one of the four ways
   - When the returned commands are copied to a clean host
   - Then the outside sensor stays running and waits for its pairing offer
2. **Bad request** (R3, R4)
   - Given a public way without addresses, a `/0` range, a private address or an unknown way
   - When the link is created
   - Then it is refused and no link is stored
3. **Who can carry** (R2)
   - Given a sensor inside without the right for this work
   - When the sensors are listed
   - Then it is marked not usable with what is missing
4. **Wrong digits** (R5)
   - Given a link waiting for approval
   - When a wrong check is sent five times, also in parallel
   - Then nothing is approved, each try is audited, and the pairing ends

## Permissions and isolation

- Who may do it: `integrations:manage` with re-verification when the organization requires it; lists need
  `integrations:read`. Session only.
- Another organization: 404.
- What could be abused: guessing the check (five tries, no digits returned); the command leaking the code (standard
  input, single use, 30 minutes); a command built from caller input (mailbox name, addresses and transport are
  validated against fixed grammars).
- Audit: link created (way), approval refused (number of wrong tries, whether the pairing ended), link approved.

## Data

- Migration: two columns on `edge_links` (`transport`, `approve_failures`); the constraint is added unvalidated.
- Existing data: unchanged; older links have no `transport` and keep working.
- Size: at most 5 live links per organization.

## Interface

`POST /api/v1/integrations/edge-links` takes `transport` and `allowed_addresses` and returns `commands`.
`GET /api/v1/integrations/edge-links/relays` lists the sensors. The link no longer returns `check`.

## Out of scope

- The console page, checks for vulnerabilities from outside, and "scan now".

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | `edgesync` `TestInstallCommand_RunsEdge` |
| R2 | `edgesync` `TestRelays` |
| R3, R4 | `edgesync` `TestCreate_TransportAndAllowedAddresses`, `TestCreate_MailboxNameTheRelayReads` |
| R5 | `edgesync` `TestView_HasNoCheck`, `TestApprove_FiveWrongTriesEnds`, `TestApprove_ParallelWrongTriesAreCounted`; `tests/integration` `TestEdgeLinkRepo_TransportAndWrongTries` |
