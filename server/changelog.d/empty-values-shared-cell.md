### Fixed: empty values show the shared empty mark with a reason

- Empty cells that were typed by hand ("-", "—", a blank) now show the shared empty mark, with
  hover text that says why the value is missing ("No reason given", "No finding linked yet",
  "No key set"). Pages: finding approvals, SCM connections, emerging threat affected assets,
  tool sources, and in the console the approvals, content catalog, content packs,
  announcements, organization dashboard data and audit chain views. Console sentences that
  printed "-" for a missing part now use a word ("unknown", "none set").
- The target mappings figures in the console say the numbers could not be read instead of
  showing dashes.
- Docs: none (display fix, no documented behaviour changes)
