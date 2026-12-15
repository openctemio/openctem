### Fixed: readable names, labels and long text across the console

- A notice about a missing permission names it in words ("View organization dashboards") instead of the permission code, in every place that names one.
- Notification channels, source control and ticketing share one provider name list; a provider the list does not know yet shows as words, not as `azure_devops`.
- The extra details of an exposure read "Has MX record" and "Certificates in transparency logs" instead of "Has mx" and "Ct certificates".
- A remediation task, detection rule or wordlist with no name shows "Untitled" instead of an empty link.
- Long descriptions in cards (compliance frameworks, import mappings, pentest checklists and report templates, proxy pools) and long suggestion titles stop after two lines, with the full text on hover and "Show more" on long ones.
- Wordlists and Detection rules keep the "In use" switch and the Edit and Delete buttons in view on a phone by moving Version under the name.
- A finding whose title is its CVE id shows the id once.
- Tiles saved before typed widgets show their own name instead of "Earlier tile".
- The asset inventory's counts follow the list's attribution, so the page and the sidebar share one request.
- Docs: none (display fixes; no setting or workflow changes)
