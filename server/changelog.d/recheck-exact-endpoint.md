### Fixed: a re-check goes to the address the finding was seen on

- A re-check of a web finding whose URL has an unusual path (a percent sign that is no escape) was sent to the bare host. On a host that answers on both http and https the tool could check the other one, and the fix was never confirmed. The re-check now reads the address from the finding's own detection evidence, else from its recorded web service and port.
- The re-check's run and timeline entry say where the address came from (`endpoint_source`: `recorded`, `evidence`, `service` or `asset`). When no usable address was recorded, the reason says so, and a check that finds nothing does not confirm a fix.
- Docs: none (the public docs do not describe how a re-check picks its address)
