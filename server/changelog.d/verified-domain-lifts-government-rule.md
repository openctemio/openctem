### Behaviour change: a verified domain lifts the government-name rule for its organization

- Government and military names (`*.gov`, `*.mil`, `gov.<country>`, ...)
  stay out of scope by default. An organization that has verified one of
  those domains (Settings > Verified domains, DNS proof) may now add that domain and
  its subdomains to its own scope without asking a platform owner for an
  exception. Other organizations are not affected, and a domain whose proof
  lapses stops lifting the rule within seconds.
- A scope entry the verified domain let in is audited with
  `government_rule_lifted_by_verified_domain` naming the domain.
- Platform exceptions, the switch that turns the rule off, and the other
  scope guardrails are unchanged.
- **Upgrade note:** no migration. Organizations that already verified a
  government domain can add it to scope after the upgrade. There is no
  switch to undo this: the DNS proof is the organization's own authority
  over the domain. Removing the verified domain (Settings > Verified domains) puts
  the rule back for it.
- Docs: server/docs/architecture/scope-guardrails.md
