# Domain registration expiry as an exposure

- Status: Building
- Design: [RFC-036 External attack surface management](../rfcs/RFC-036-easm.md),
  [RFC-075 Asset freshness](../rfcs/RFC-075-asset-freshness.md)

## Problem

A domain that is not renewed stops answering, and later anyone can register it
and receive its mail and its visitors. The registration lookup (`lookup.rdap`)
already stores the expiry date on the domain asset, but nothing reads it: a
person sees it only when they open that asset. It is solved when an expiring or
expired domain appears by itself on the attack surface pages, in the alerts and
in the weekly digest, early enough to renew it, and goes away by itself after
the renewal.

## Requirements

- **R1.** A registered domain of the organization whose registration ends within
  30 days raises one `domain_expiring` exposure: **medium**, and **high** from 7
  days before the date.
- **R2.** A registration that has ended raises one `domain_expired` exposure,
  **critical**, which replaces the `domain_expiring` one. It has ended when the
  registry says so, never because a stored date has passed:
  - the registry lists the domain as `redemption period` or `pending delete`,
    whatever date it shows; or
  - the date has passed, and a lookup made at least 24 hours after it still
    returned that date, or found the domain no longer registered.
- **R3.** Past the date but without that proof (no lookup since, a date a person
  typed in, a registry without a lookup service, or the status
  `auto renew period`), the exposure stays `domain_expiring`, high, and says that
  the date has passed and the domain can probably still be renewed.
- **R4.** Nothing is raised when no date is known, when the date cannot be read,
  for a name below a registered domain, or for a domain whose date the registry
  has moved forward (`auto renew period` included).
- **R5.** One registered domain raises one exposure, however many asset rows spell
  it. The row with the newest lookup decides.
- **R6.** When a later lookup shows a date more than 30 days ahead, the open
  exposure is resolved with a note, without a person. A lookup that fails or
  returns no date resolves nothing.
- **R7.** Each expiry date is its own exposure. Accepting this year's does not hide
  next year's, and next year's alerts again. The same date seen again changes
  nothing a person decided.
- **R8.** The exposures count on the attack surface overview, in the posture grade
  (expiring: misconfiguration, expired: hijackable), on the Changes page and in
  the weekly digest, as their own kind of change: "expiring or expired domain".
- **R9.** While a domain is inside the window or past its date, its next
  registration lookup is due one day after the last one instead of seven, so a
  renewal is seen the next day. The platform itself contacts nobody: the lookup
  stays a sensor job with its usual gates.

## Acceptance scenarios

1. **Severity steps** (R1)
   - Given a domain with an expiry date 31, 30, 8, 7 and 1 days ahead
   - When the check runs
   - Then nothing, medium, medium, high, high
2. **Expired, confirmed** (R2)
   - Given an open `domain_expiring` exposure and a lookup 24 hours after the date
     that still shows it
   - When the check runs
   - Then `domain_expired` is open, critical, and `domain_expiring` is resolved
3. **The registry is deleting it** (R2)
   - Given the status `redemption period` and a date eleven months ahead
   - When the check runs
   - Then `domain_expired` is open, critical
4. **No longer registered** (R2, R4)
   - Given a past date and a later lookup that found no registration: critical
   - Given a future date, or no date, and the same answer: nothing is raised for it
5. **Past the date, no proof** (R3)
   - Given a past date and a last lookup before it, 23 hours after it, or none; or
     the status `auto renew period`; or a later answer without a date
   - When the check runs
   - Then `domain_expiring`, high, and never `domain_expired`
6. **Nothing to say** (R4)
   - Given no date, an unreadable date, `www.example.com` with a date, a public
     suffix, or `auto renew period` with next year's date
   - When the check runs
   - Then no exposure
7. **One domain, several rows** (R5)
   - Given `example.com`, `Example.com.` and `www.example.com`
   - When the check runs, also twice or on two servers at once
   - Then one exposure, for `example.com`, from the newest lookup
8. **Renewed** (R6)
   - Given an open exposure
   - When a lookup returns a date a year later and the check runs
   - Then the exposure is resolved by the platform, with a history entry
   - And when the lookup returned no date, it stays open
9. **Next year** (R7)
   - Given last year's exposure, accepted by a person
   - When the new date comes within 30 days
   - Then a new exposure opens, and the accepted one is unchanged
10. **Seen** (R8)
    - Given a new `domain_expiring` exposure this week
    - Then the overview, the posture facts, `GET /api/v1/easm/changes`
      (`domain_expiring`) and the weekly digest contain it by name
11. **Looked up sooner** (R9)
    - Given a domain in the window whose lookup is due in five days
    - When the check runs
    - Then it is due one day after its last lookup; a domain outside the window
      and a paused lookup keep their time
12. **The answer replaces the answer before it** (R2, R6)
    - Given a stored `redemption period`
    - When a lookup returns `active` and a new date
    - Then the stored registration holds only the new answer
13. **Whose domain** (isolation)
    - Given another organization with the same domain, a domain waiting for
      review outside the scope, a rejected one and a deleted one
    - When the check runs for this organization
    - Then none of them raises, resolves or reschedules anything

## Permissions and isolation

- Who may do it: a background check, no new endpoint. The exposures are read with
  `exposures:read` and triaged as before; the changes with `assets:read`.
- Data scope: unchanged. The exposure is linked to the domain asset, so a person
  who cannot see the asset cannot see it.
- Another organization: every read and write carries the organization's id.
- What could be abused, and what stops it: a sensor or an import can write a false
  date on a domain it reports. It can raise or close this exposure for its own
  organization only, never overrule a person's decision, and a typed or imported
  date alone never gives `critical`. Registry text is shown as text, and only
  known statuses are compared.
- Audit: the exposure history records each opening and closing. Alerts follow the
  existing rules (medium and above on a confirmed asset at once, within the hourly
  limit; the rest in the daily digest).

## Data

- Migration: two values join the check constraint on `exposure_events.event_type`
  (added `NOT VALID`, validated by a second migration, no rewrite). Down removes the rows of the two types.
- Existing data: unchanged. Stored dates are judged on the first run. `critical`
  needs a lookup made after the upgrade, since older rows do not record which date
  the lookup itself returned.
- Size: one query an hour per organization over its domain assets. Measured in the
  pull request.

## Interface

- Source `domain_registration`, shown as "Registry data". On the Exposures page the group
  "DNS changes" becomes "DNS and domains" and holds both types.
- The title leads with the domain and says what happened: "example.com expires on
  2027-03-01", "example.com passed its expiry date on 2027-03-01", "example.com
  expired", "example.com is being released", "example.com is no longer registered".
- The summary says what to do: "Renew it at the registrar", "Ask the registrar to
  restore it now", "Register it again before someone else does".
- For a domain being released, the date is shown as "Date the registry shows".
- Runs every hour for each organization with the attack surface module. No new
  setting.

## Out of scope

- Transfer locks as a posture fact: they belong with the posture facts of the DNS
  series and its asset tab.
- A second alert when the severity steps from medium to high:
  [its own spec](easm-expiry-second-alert.md), together with certificates.
- A ready-made automation for this exposure.

## Open questions

| Question | Answer |
|---|---|
| Some registries move the date a year ahead on the expiry day, before the owner has paid. The exposure then closes, and returns as critical only when the registry starts to delete the domain. Keep a low exposure during `auto renew period`? | No. Every renewed domain carries that status for up to 45 days, so it would be a false alarm nearly every time. |

## Tests

| Requirement | Test |
|---|---|
| R1 to R5 | `internal/app/domainexpiry`: `TestJudge`, `TestCheckTenant_*`, `TestEventWording` |
| R5, R6, R7, R9, isolation | `internal/infra/postgres`: `TestDomainExpiry*` (database) |
| R2, R6 (stored answer) | `internal/app/ingest`: `TestRegistrationAnswer*` |
| R8 | `pkg/domain/exposure`, `pkg/domain/posture`, `internal/app/easm`: `TestDomainExpiry*`; `internal/infra/postgres`: `TestDomainExpiryIsATypedChange` (database); web: `domain-expiry.test.tsx` |
