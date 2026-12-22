# A second alert a week before a domain or a certificate expires

- Status: Building
- Design: [EASM alerts](../architecture/easm.md), [domain expiry](easm-domain-expiry.md)

## Problem

An expiring domain or certificate is announced once, 30 days before the date. That is
early enough to be forgotten. At 7 days the exposure becomes high without telling anyone,
and for a certificate a scan reported it does not even become high: a later scan refreshes
the time it was seen, not its severity.

## Requirements

- **R1.** When an open `domain_expiring` or `certificate_expiring` exposure becomes high,
  it is announced once more, as "7 days or less left".
- **R2.** Once per expiry date. An exposure that was found as high, or that goes back to medium
  and becomes high again, is not announced again within 35 days. A host keeps one
  certificate exposure for all its certificates, so next year's is announced again.
- **R3.** A certificate exposure from a scan takes the severity of the latest scan, as one
  from certificate logs already does. A severity a person set stays.
- **R4.** Nothing is sent for an exposure that is accepted, a false positive or resolved, or
  whose asset is rejected or deleted.
- **R5.** The existing rules decide where it goes: at once for a confirmed asset within the
  hourly limit, else the daily digest. Other exposure types do not get a second alert.

## Acceptance scenarios

1. **Domain** (R1, R2): medium at 20 days, announced. At 7 days: high, announced again. At 6
   days, and on a second server: nothing.
2. **Certificate from logs, and from a scan** (R1, R3): the same, for each source.
3. **Late discovery** (R2): first seen at 5 days, high. One announcement.
4. **A person decided** (R3, R4): accepted at 20 days, or lowered to low by a person: nothing at 7
   days, and the person's severity stays.
5. **Renewed** (R4): the date moved before day 7: resolved, nothing is sent.
6. **Other types** (R5): an open port that becomes high: no second alert.
7. **Isolation**: another organization with the same name gets nothing.

## Permissions and isolation

No new endpoint. The announcement is written in the same transaction as the severity, for
the exposure's own organization, with the asset's visibility rules for channels. A scan can
raise the severity of its own organization's exposure only, which it already can.

## Data

- Migration: none. The announcement writes an entry in the exposure's history, which also
  remembers it. The highest severity an exposure ever had (`peak_severity`) cannot be the
  memory: it stays high after the first year of a host's certificates.
- Existing data: exposures that are medium today and inside 7 days are announced once after
  the upgrade, within the hourly limit.

## Interface

- Alert reason `due_soon`; title "7 days or less left: example.com expires on 2027-03-08".
- The exposure's activity shows the entry "7 days or less left: the severity is now high."
- No new setting. The weekly digest is unchanged: it lists new exposures.

## Out of scope

- More steps (14 days, 1 day), and a setting for the days.

## Open questions

| Question | Answer |
|---|---|
| Also when someone set the exposure to "in progress"? | Yes. Work that was started is what gets forgotten; accepting it is how to silence it. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4, R5, isolation | `internal/infra/postgres`: `TestEASMAlerts_DueSoon` (database); `pkg/domain/easmalert`: `TestDueSoon` |
| R3 | `internal/app/exposurebridge`: `TestCertificateExpiry_SeverityFollowsTheScan` |
