### Added: expiring and expired domains are exposures

- A domain whose registration ends within 30 days raises an exposure: medium, high from 7 days before the
  date, critical once the registry shows that the registration ended. It uses the registration data that
  lookups already store, or a date typed on the asset. It resolves by itself when a later lookup shows a new date.
- It counts in the attack surface overview, the posture grade, the Changes page, the alerts and the weekly digest.
  A domain in that window is looked up every day instead of every week.
- **Upgrade note:** migrations `domain_expiry_exposures` and `domain_expiry_exposures_validate` add two exposure
  types; no stored row changes. The first run after the upgrade reports the domains that already expire soon.
- Docs: server/docs/architecture/easm-domain-expiry.md
