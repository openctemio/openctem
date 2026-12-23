# Domain registration expiry

> Spec: [easm-domain-expiry](../specs/easm-domain-expiry.md). Part of
> [EASM](easm.md). Built.

A domain that is not renewed stops working, and later anyone can register it.
An hourly check turns the registration data on the organization's domain assets
into `domain_expiring` and `domain_expired` exposures. It reads stored data only:
the platform asks no registry. The lookups are `lookup.rdap` sensor jobs
([asset freshness](asset-freshness.md), [asset coverage](asset-coverage.md)).

## What it reads

| Data | Where | Meaning |
|---|---|---|
| Expiry date | `properties.expires_at` of the domain asset | the known date, from a lookup, an import or a person |
| Registry's answer | `properties.whois` | the last answer as a whole: `expires_at` (the date that answer gave), `status` (RFC 8056 statuses), `rdap_status` (`not_registered`, `registry_has_no_rdap`) |
| Time of the lookup | `asset_attribute_freshness`, class `registration` | when a lookup last answered |

Each answer replaces the `whois` block, so an old `redemption period` never
outlives the answer it came from. `expires_at` on the asset survives an answer
without a date. That is why the block carries its own date: only a date the
registry itself repeated after the day proves that the registration ended.

## The rules

| Situation | Exposure | Severity |
|---|---|---|
| more than 30 days left | none; an open one is resolved | |
| 30 days or less | `domain_expiring` | medium |
| 7 days or less | `domain_expiring` | high |
| date passed, not proven | `domain_expiring`, reason `date passed` | high |
| date passed, and a lookup at least 24 hours later still shows it | `domain_expired` | critical |
| date passed, and a later lookup finds no registration | `domain_expired`, reason `not registered` | critical |
| status `redemption period` or `pending delete`, any date | `domain_expired`, reason `being released` | critical |
| no readable date and none of these statuses | nothing raised, nothing resolved | |

A registry that renews automatically moves the date a year ahead on the expiry
day and sets `auto renew period`, before the owner has paid. The exposure is then
resolved. If the registrar gives the domain back, the registry answers
`redemption period` and the exposure returns as critical.

Many country-code registries have no RDAP service. A date a person typed on the
asset, or an import, is judged by the same rules and never becomes critical.

## One domain, one exposure

- Only a registrable domain counts (ICANN section of the public suffix list),
  never a name below it. When several rows spell the same domain, the one with
  the newest lookup decides.
- The identity of the exposure is the domain and the date, so next year's expiry
  is a new exposure with a new alert, and a decision about this year's stays.
- Whose domains: the same rule as the [DNS checks](easm-dns-checks.md). The asset's
  status does not matter, except archived: an expired domain stops answering
  and its asset goes stale.
- An exposure this check resolved itself opens again if the same date comes back.
  One a person closed or accepted never does. Rejecting the name resolves it
  with the name's other exposures.

While a domain has such an exposure, its next `lookup.rdap` is due one day after
the last one, so a renewal shows the next day. A paused or blocked lookup keeps
its time.

## Where it shows

The Exposures page, the attack surface overview, the posture grade (expiring:
misconfiguration, expired: hijackable subdomains), the Changes page and the weekly
digest (kind `domain_expiring`), and the [EASM alerts](easm.md): one when it is found, one more at 7 days.

## Threat model

- Every query is limited to the tenant.
- A sensor or an import can report a false date. It affects only that
  organization's own exposure, and never a person's decision.
- Registry text is untrusted: statuses are compared with fixed values, and only
  the parsed date and the asset's own name reach the exposure.

## Code

`internal/app/domainexpiry` (rules, service),
`internal/infra/postgres/domain_expiry_repository.go`,
`internal/infra/controller/domain_expiry.go` (hourly, attack surface module),
`internal/app/ingest/mappers.go` (`registrationAnswer`), migrations
`domain_expiry_exposures` and `domain_expiry_exposures_validate`.
