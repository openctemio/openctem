### Behaviour change: Tenable.sc findings close only on proof from the same machine

- A Tenable.sc finding no longer closes because a scan did not report it, or only because Tenable.sc marks it mitigated. It closes when a host check of the same machine, taken after it was last seen, shows the scan completed, the host answered, the login worked when the check needs it, the check was in the policy, the plugin feed was current, the port was open, and the vulnerability was not found.
- License rotation (aging, purge, recycle), failed logins and reused addresses (DHCP) no longer close findings that were simply not checked. A different host on the same address is another machine.
- Each evaluation is kept with its result and reason (for example "login failed" or "not in the scan policy"). Switching rotation on or off closes nothing.
- Needs a connector release that reports host checks; until then Tenable.sc findings stay open. New tables `va_finding_keys`, `va_host_checks`, `va_finding_checks` (migration `20261221071040`, additive; no downtime, no data change).
- Docs: server/docs/architecture/tenable-sc-connector.md
