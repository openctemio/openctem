### Changed: Attack surface Review asks "Is this network yours?" in a table with bulk decisions

- The networks another organization announces are one row each in the shared table: the network (AS number and the announcing organization), its addresses (opening in place), the names they were seen from, and one set of decisions: **Ours** (records the whole network as yours), **Not ours** (records it as not yours, marks its addresses and stops asking), and in More the narrower **Add only these addresses** and **Mark only these addresses not ours**, which leave the network question open. The duplicate "Yes, it is ours" / "Add anyway" / "No, not ours" / "Not ours" buttons are gone.
- Select several networks to mark them as ours or not ours at once: one confirmation lists them, each network is still sent, checked, audited and undoable on its own, and a partial failure says how many were saved.
- The third-party note is said once above the rows instead of on every row.
- The Review tab badge and the sidebar badge count each open "Is this network yours?" question (`GET /api/v1/easm/suggestions` `total`), and the tab no longer says "Nothing to decide" while a network question waits. The overview says how many networks wait for confirmation.
- Docs: https://docs.openctem.io/how-it-works/attack-surface/decisions/
