### Fixed: lookups, lists and forms that showed the wrong thing

- Threat intelligence, CVE lookup: shows the KEV entry and the EPSS score the API returns (it read fields the API does not send, so it always said "not in KEV" and "no data").
- Emerging threats: an alert of a CVE the source rejected reads "No action needed" and offers no remediation task as its main action.
- CI, Override a commit: the repository list shows every repository by name (a pipeline stored without a name no longer gives a blank row), and each field says what is wrong (commit id length, reason length, hours 1 to 168).
- Compliance: Export on the Frameworks tab exports the frameworks and their counts instead of "No data to export"; Missing counts the controls nobody assessed, as the Controls tab lists them; the Controls tab with no controls says which framework is shown and offers the others; the header button and tabs are translated.
- Program health: a fall in open findings reads "922 fewer open than at the start" instead of "-922 open", and the validation row says "Too few" when the share is under the target range.
- CTEM maturity: a part with nothing to measure reads "Not scored" and the overall says it cannot be computed yet, instead of a red 0 / 100.
- Add indicator (threat intelligence): what is wrong shows under Value and Confidence with the format of the chosen type, a duplicate says "This indicator already exists in the list", and the button and title use one name (indicator).
- Security, SCM connections: Add and Edit require the organization for an Azure DevOps connection and say so; Sync repositories is disabled with the reason for a connection in error or without its organization.
- Docs: none (corrections to what existing pages show; no setting, route or documented behaviour changes)
