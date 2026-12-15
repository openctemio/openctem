### Fixed: a run that waits for a sensor opens again

- Opening the run of a scan whose zone had no sensor to take the job showed the error page: the run's zone routing sent `sensor_ids: null` for that zone. The server now always sends a list (also for runs recorded before), and the run sheet reads a missing list as empty.
- Docs: none (bug fix, no behaviour change to document)
