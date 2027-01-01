### Fixed: a block page no longer reopens a closed finding

- A scan result whose stored answer is an edge protection's block page or a rate-limit answer no longer reopens a
  finding that was closed. The sighting and its evidence are still recorded, the timeline says the finding was seen
  only behind a block page, and a later clean result reopens it as before.

Docs: server/docs/architecture/held-findings.md
