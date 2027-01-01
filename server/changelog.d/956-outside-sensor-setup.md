### Security: pairing an outside sensor needs the digits read on its host

- The edge link API no longer returns the 12-digit check. A person types the digits the outside host printed; a wrong
  try is counted and audited, and the fifth ends the pairing and wipes its keys.
- Docs: https://docs.openctem.io/sensors/external-scanning/
- **Upgrade note:** a script that reads `check` from `GET /integrations/edge-links/{id}` and sends it back to
  `approve` stops working; take the digits from the outside host's log. Migration `20270101071758`.

### Fixed: the command for an outside sensor starts one

- Creating a link returns the commands for both hosts for the chosen way (`transport`: `bucket`, `tunnel`, `public`
  with `allowed_addresses`, or `folder`). The start command runs `edge run` with its mailbox, a temporary folder and
  the sensor's system call filter, and the pairing code is not on a command line. Outside sensors installed earlier
  keep working.
- `GET /integrations/edge-links/relays` lists the organization's sensors that can carry the results and what each
  other one misses.
- Docs: https://docs.openctem.io/sensors/external-scanning/

### Fixed: a sensor can be chosen to carry an outside sensor's results

- The platform dropped the `edge_sync` tool from every sensor report, so no sensor qualified as the relay. It is kept now; the sensor also needs a release that reports it.
- Docs: https://docs.openctem.io/sensors/external-scanning/
