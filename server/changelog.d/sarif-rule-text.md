### Fixed: a code finding imported from SARIF keeps the rule's text

- The long description of the rule, its advice on the fix and the scanner's whole message about the place are now stored with the finding. Until now only the short description was.
- Findings that are already stored get the text with the next import or scan of the same tool; nothing has to be deleted, and no finding is stored twice.
- A second report now also updates the fix advice of a stored finding, for every scanner. Steps and other text that a person wrote stay as they are.
- Advice that a rule gives for every match does not put findings into one remediation group.
- Docs: server/docs/architecture/finding-source-records.md, server/docs/architecture/ctis-receiver.md
