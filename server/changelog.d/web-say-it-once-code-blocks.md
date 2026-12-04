### Fixed: text said once, commands that never break inside a word, whole sensor versions

- A notice whose text repeats its title says only what it adds: the sensor drawer's "Access revoked" problem and the "Derived from the heartbeat" setup notice no longer start their sentence with the title (shared notice and one helper, `lib/repeated-text`).
- The sensor drawer's findings count opens the findings that sensor reported; the bare link line under the figures, which read as a heading with nothing under it, is gone.
- Blocks of commands and data (sensor install commands, scanner address snippets, JSON property values, mapping versions, secret values, evidence code) use one shared block: commands keep their lines and scroll inside the block, data wraps at spaces; no word is broken in the middle ("tha / t").
- Sensors list: the Version column (release and its tag) is never cut beside a wider Host column.
- Scan runs: a run with no duration shows the same empty mark as its other empty cells.
- A team member whose name is their e-mail address shows it once; a report whose name already contains its campaign's name, or that is listed on its campaign's page, shows no campaign line under it.
- Docs: none (presentation of existing pages; no behaviour, request or wording of the API changes)
