### Changed: Scope opens on four views with their counts: In scope, Out of scope, Not decided, Waiting

- The figure strip on Scope is now the one way to switch lists: In scope and Out of scope count rules, Not decided counts found assets that are in neither list, and Waiting (shown only while the organization asks for approvals or something waits) counts changes. The "Show" menu is gone.
- Not decided is a new view: it says what scans do with these assets today (with a link to change it), lists the shared provider addresses to settle, and lists the found assets themselves with the inventory's bulk actions.
- Under In scope, "Covers n known assets" keeps asset and rule counts apart.
- Links use `/scope?view=out`, `?view=undecided` and `?view=waiting`; older `?tab=` links (entries, exclusions, approvals) still open the right view, and links that pointed at the exclusions list now land on it.
- Docs: https://docs.openctem.io/scanning/scope/
