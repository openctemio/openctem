### Added: "Add a relay sensor" on the Feed delivery card

- The Feed delivery card shows how to add a relay sensor on the platform server (the installer kit switch or
  the compose overlay) or on another host (`sudo openctem-relay-command`, `./openctem relay-command`), as text
  to copy. The console never shows or issues the job signer's key.
- In relay mode with no relay, the card says so and points to those steps. It also says when a relay sensor is
  on its way, when one is ready while delivery is direct, and names a relay sensor that enrolled when three were
  already chosen. The shared sensor token dialog no longer suits relays and says where to go instead.
- Docs: https://docs.openctem.io/operations/vulnerability-feed-setup/#option-4-relay-through-a-sensor
