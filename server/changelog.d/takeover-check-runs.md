### Fixed: the subdomain takeover check runs, and a step no sensor can take no longer holds a scan

- The takeover check step of the shipped scan workflows asked for a sensor with a capability no sensor reports, so nobody took the job and the scan waited until its deadline. The job now asks for what really runs it, nuclei templates limited to the takeover ones. Its findings are still shown as attack surface findings.
- A step whose job needs something none of your sensors reports is skipped at once with the reason, when the scan starts or when the step's turn comes. The scan goes on with the other steps. If a sensor that can take it is only offline, the step waits as before.
- The scan preview shows the same reason before you run the scan.
- Docs: server/docs/architecture/scan-stages.md, server/docs/architecture/tool-availability.md
- **Upgrade note:** scans already waiting for a takeover check end at their own deadline; the next run is right.
