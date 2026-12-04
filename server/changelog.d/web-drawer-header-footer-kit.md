### Fixed: drawer header controls share one size, every drawer opens its page the same way

- The finding drawer header and the finding page's properties: Status and Severity are the kit's small control, the same height and text size as Assign beside them (they drew 12 px text beside 14 px). A remediation task's findings table keeps the compact chip. The CVSS score beside Severity is 12 px instead of 10 px.
- Remediation task, campaign and asset group drawers open their full page with the same filled "Open full page" button as the finding drawer, after the "1 of 9" arrows, instead of a plain text link or an outline button.
- An identifier in a drawer or page title (CVE, GHSA, CWE) is kept on one line: "(CVE-2023-" no longer ends a line with "34362)" on the next.
- Docs: none (layout only; no setting or behaviour to document)
