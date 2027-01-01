### Fixed: the version to upgrade to is shown for findings made by version comparison

- A finding made by comparing version numbers showed no fixed version and no upgrade, though the range it matched named one. The exclusive upper bound of that range (`< 8.2.36`) is now used as the fix on the finding page, the page of the CVE, over MCP and in the AI evidence, as the remediation groups already did. An inclusive bound (`<= 7.4.33`) names no fix.
- Docs: server/docs/architecture/vulnerability-page.md
