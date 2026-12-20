### Changed: codeless sensor pairing is bound to one organization

- A sensor that starts pairing without a console code is now bound to one organization: the one its join hint names, or the installation's only organization (a re-pair is bound by the sensor it re-pairs). Only that organization can look up, approve or refuse its code; another organization gets the usual not-found answer, and the intended organization gets an audit entry.
- On an installation with several organizations, a sensor that starts without a code, token or organization is refused (`pairing-organization-required`): use the console's pairing code (the Add sensor dialog) until sensors send the join hint.
- Open codeless pairing requests are capped per organization (100 each) instead of platform-wide, and the platform-wide start budget is replaced by these per-organization caps (the per-address budgets stay).
- Migration `sensor_pairings_org_hint` adds a nullable column and a partial index on `sensor_pairings` (small table, no backfill, no API stop). Requests open during the upgrade cannot be claimed; sensors open a new one within 10 minutes. Paired sensors are not affected.
- Docs: server/docs/rfcs/RFC-052-sensor-pairing-and-authorization.md
