### Fixed: emerging threat advice follows the alert's own exploit facts

- An emerging threat whose score parts were not recorded could show "Patch within your SLA: it is not known to be exploited yet" beside "Known exploited (KEV): Yes", ransomware use and a high EPSS. The advice now counts the exploit facts stored on the alert as well as the vulnerability record's, so a known exploited alert on a confirmed asset is advised "patch now".
- Docs: server/docs/rfcs/RFC-117-emerging-threat-alerts.md
