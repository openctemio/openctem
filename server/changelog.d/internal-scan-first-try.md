### Behaviour change: internal scanning works on the first try

- Add sensor: after the answer "Internal networks" (or "Both"), the approval
  form starts with the networks named there and, for an internal network
  scanner, needs them (or an existing scan zone picked under More options)
  before Approve is enabled. The approval then creates the scan zone with the
  sensor in it, so the first scan of a private address runs. Approvals that
  start elsewhere (the code page, the sensors list) keep the networks
  optional.
- A run refused because its only targets are private addresses and the
  organization has no scan zone (`INTERNAL_TARGET_OUTSIDE_ZONES`) now lists
  those targets in `details.refused` (code `zone_none`, fix `add_zone`). Every
  refusal panel of the console (run, quick scan, scan create and edit)
  offers "Create a zone for these ranges", which opens the zone dialog with
  exactly those ranges, for people with `sensors:zones:write`.
- The rules themselves stay: a private target is scanned only inside a scan
  zone, and the host owner's consent line (`SENSOR_ALLOW_PRIVATE_TARGETS=1`)
  is still in the install command.
- **Upgrade note:** nothing to do. Existing sensors and zones are unchanged;
  only the approval of a sensor installed with the "Internal networks"
  answer now asks for its networks.
- Docs: server/docs/architecture/sensor-pairing.md, server/docs/architecture/scan-zones.md
