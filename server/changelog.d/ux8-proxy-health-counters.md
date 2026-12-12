### Fixed: a proxy pool's health keeps following the sensors' reports

- A proxy endpoint's health counters (failures in a row, quarantines, clean connections in probation) stop at the largest value their columns hold. A counter that had reached it made every later report of the pool fail to save (the sensor's egress report answered 500), so the pool kept showing its last health, for example "Healthy, 100%", while every job reported the proxy down.
- No upgrade step: the next report of an affected pool is stored again.
- Docs: none (no setting or workflow changes)
