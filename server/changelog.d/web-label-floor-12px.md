### Fixed: small labels in the sidebar, scans, pentest, tools and ticket mapping are 12px

- The sidebar's Beta and Soon marks use the shared mark (12px, in the console language) instead of 10px pills, so a feature in beta no longer makes its sidebar row taller.
- Chips and notes that were set to 10 or 11px are back at the 12px label size: workflow preview and step inspector, tool list, scan error help, pasted target kinds, pentest checklists, targets and report templates, ticket field mapping, attack paths and web surface status codes.
- A new check keeps text under 12px from coming back: each file may only lower its count.
- Docs: none (no behaviour change; web/docs/ui-style-contract.md already sets the 12px floor)
