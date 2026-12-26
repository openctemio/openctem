### Changed: clearer texts during the first day

- **Scan wizard:** a scanner that a sensor has but may not run now says "Allow it on the sensor" instead of "Add a sensor". Workflow readiness has a new reason code for it, `tool_not_allowed`.
- **Sensors:** a code that is not found names the command that shows the current one. Deleting a sensor says that the program keeps running on its host, and how to remove it. Zone coverage names a zone whose only sensor is late. Adding a sensor says to use a Linux host.
- **Email settings:** the result of a test email stays on the page. A refused address names the page where it can be allowed.
- **Console:** an emergency access account that was never tested becomes overdue 90 days after it was created, not on the first day. The Health page says how a backup result gets there.
- **Integrations:** a refused server address is explained without the name of a request field.
- Docs: server/docs/architecture/scan-stages.md
