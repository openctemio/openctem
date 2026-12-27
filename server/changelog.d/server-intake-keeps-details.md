### Fixed: a finding keeps all the details its report carried

- Details of a contract, a policy or a control were lost when the report gave the finding another type, for example a weakness reported with a function selector or a policy name. They are now stored with the finding.
- The type, priority, deadline and practice of a finding do not change. A finding stored earlier gets the missing details when a scan reports it again.
- Some values that were never stored are kept too: the cloud provider, service, namespace and query of a policy, and the flash loan, price oracle and proof details of a contract finding.
- Docs: server/docs/architecture/ctis-receiver.md
