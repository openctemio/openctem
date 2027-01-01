### Fixed: A finding that came back is not closed again on silence

- A scan that does not report a finding no longer closes it when an automatic close of it was undone in the last 30 days, unless the scan says that the check ran and got an answer. The finding's timeline says why it stays open.
- With a sensor that lists what ran, a web check listed neither as answered nor as unanswered no longer closes its finding.
- The finding page shows how often a finding was seen again after closing.

Docs: server/docs/architecture/finding-closure.md
