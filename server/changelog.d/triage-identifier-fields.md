### Changed: AI triage and AI agents apply one rule to identifier fields

- The source, tool, CVE, CWE, OWASP and compliance fields of a finding follow the rule AI agents already apply before anything is sent to the AI provider: a value the platform recognizes as a credential is left out, and the other fields stay.
- Docs: none (the settings and the feature stay as described)
