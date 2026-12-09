### Fixed: states and criticality look the same on every page

- An on or off state (workflows, automations, assignment rules, indicators, threat actors, console
  target mappings) is now one shared state pill with an icon and the word, as on the console
  Organizations list. Trusts, owner invitations, member and account two-factor, platform user
  states and SCIM tokens use the same pill instead of a coloured badge or a bold word.
- Criticality on business services, business units, crown jewels, asset groups, attack paths,
  campaign service pickers, vulnerability affected assets and exposure context is the shared
  criticality badge (bars and the word), never a tinted badge.
- Supporting facts (internet-facing, KEV, EPSS, attack path, package ecosystem, license, fix
  available) and capability usage ("3 tools", "0 sensors" in words) are neutral chips.
- A new test fails when a page puts a colour class on a badge or hand-styles a coloured state
  pill, in both the app and the platform console; the remaining instances are listed and may only
  go down.
- Docs: none (visual consistency fix, no behaviour change)
