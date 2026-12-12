### Fixed: one toast per act and one word per action in asset groups and scans

- Asset groups: creating a group shows one confirmation (it showed two), and a failed create one error. Deleting a group no longer shows "Not found" errors before "Asset group deleted": the deleted group's own data is dropped instead of being requested again. The Review step of New group no longer says "0 total" for a group whose members come from a rule or a pasted list; with hand-picked assets beside a rule it says how many were picked by hand.
- Scan profiles: creating, editing or deleting a profile shows its own confirmation only; "Scan profiles refreshed" is kept for the Refresh button.
- Scan workflows: a system template is cloned with "Clone" everywhere (the detail view said "Add to my workflows" while the row menu said "Clone").
- Scans: starting a scan from the New scan wizard and from Run now use the same words, 'Scan "name" started'.
- Docs: none (toasts and labels only)
