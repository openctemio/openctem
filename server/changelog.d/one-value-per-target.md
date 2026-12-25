### Behaviour change: a scan target is always one value

- A comma or a space in the path or query of a URL is sent percent-encoded (`https://app.example.com/a,b` is saved and sent as `https://app.example.com/a%2Cb`), so the scan, its checks, its approval request and the sensor all name the same target.
- A target with a comma, a space or a control character in its host or port is refused with "write one target per entry". An asset whose name is not one target is left out of network scans and listed under "Not one target"; repositories, images and cloud accounts keep any name for the tools that take no network target.
- **Upgrade note:** a scan task queued before the update whose target is not one value is not sent: the task fails and the run page says to run the scan again.
- Docs: server/docs/architecture/active-probe-gate.md
