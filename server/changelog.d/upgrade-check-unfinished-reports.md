### Added: an upgrade says how many unfinished sensor reports it will remove

- Before it changes anything, the upgrade counts the sensor reports that were left unfinished more than 30 days ago. The first start of this version marks them as not saved and removes their stored data. When there are none it says nothing.
- Docs: none (one line in the output of the upgrade; the change itself has its own entry, "a report no longer waits for ever when the server stops at the wrong moment")
