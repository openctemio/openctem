### Fixed: a check without a result keeps its finding open

- A scan closes a finding it does not report any more. When the check that found it has no result, because it was not sent or not answered, the finding now stays open and its timeline says why.
- A sensor that confines its tools sends only web checks with nuclei. Its scans close findings of web checks; those of other ports and protocols, and of an organization's own templates, stay open unless the sensor says that the check ran.
- The run log of a scan says how many checks could not be sent from the sensor, and why.
- A retest that a sensor cannot send says so, in place of a connection error. The finding does not change.
- A host from which too many checks got no answer is shown as not fully covered; the findings of the run's other hosts are judged as usual.
- When the platform cannot read what a scan covered, nothing closes and the log now has an error, not a warning.
- Docs: server/docs/architecture/asset-coverage.md, server/docs/architecture/held-findings.md, server/docs/architecture/job-dispatch.md, server/docs/architecture/placement.md, server/docs/architecture/continuous-retest.md, server/docs/architecture/finding-closure.md, server/docs/architecture/scan-run-log.md
