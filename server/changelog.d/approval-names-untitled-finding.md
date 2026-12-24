### Fixed: an approval no longer says "Untitled finding" for a finding that has a name

- The approvals list, the question to the approver and My work name a finding the way the finding page does: its title, else its rule name, else its message, else its CVE id. The name is one line and cut when long, and a password, token or e-mail address in it is hidden on the server, before the name is cut, so the API, the bell and the mail never carry it. A password inside a URL (user:password@host) is now hidden everywhere secrets are hidden, including tickets sent to Jira and GitHub.
- Docs: none (the same people see the same approvals; only the name text changes)
