### Added: an upgrade says how many old unfinished sensor reports it found

- Before it changes anything, the upgrade counts the sensor reports that were left unfinished more than 30 days ago. This version marks them as lost at its first start and keeps their raw data 30 more days. When there are none it says nothing.
- Docs: none (one line in the output of the upgrade; the change itself has its own entry, "a report no longer waits for ever when the server stops at the wrong moment")
