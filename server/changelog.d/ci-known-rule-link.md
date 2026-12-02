### Changed: decided results in a CI upload carry their rule name and link

- The `known` list of an applied CI upload now gives each decided result the console link of its finding (`url`) and, for a result an approved suppression rule covers, the rule's name (`rule_name`, at most 128 characters). The CI runner writes them into the SARIF suppression it records for a decided result and into its "Hidden by decision" summary. No entry names a person.
- Docs: server/docs/architecture/ci-runner-identity.md ("Job output")
