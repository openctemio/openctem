### Behaviour change: a sensor a person approves is trusted in the same step by default

- When a person approves a pairing in the console (a code this
  organization created, fingerprint compared, re-verified, with permission
  to widen sensor grants), the "Trusted" box is now ticked by default for
  profiles that receive no credentials: internal network scanner, EASM,
  scanner connector, AI worker, and now the collector too. The sensor can
  then run active checks (a collector: send its asset reports) at once.
  Unticking keeps it New, as before.
- The console's install flow for a collector ticks "Trust this collector to
  push asset reports" by default as well.
- Unchanged: sensors approved through an enrollment token, codes printed by
  the sensor, re-pairs, and profiles that receive credentials
  (authenticated scanner, endpoint agent) still start New and are promoted
  on the sensor's Grant. Every trust is audited `sensor.grant_changed`
  (high) and every administrator is notified, as a promotion.
- **Upgrade note:** existing sensors keep their trust level; only new
  approvals change. An administrator who wants a new sensor to start New
  unticks "Trusted" in the approval form (or "Trust this collector" when
  creating a collector), and can lower a trusted sensor later on Sensors >
  the sensor > Grant.
- Docs: server/docs/architecture/sensor-pairing.md
