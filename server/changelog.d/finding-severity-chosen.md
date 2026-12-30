### Fixed: a finding no longer gets the severity Medium when nobody chose one

- New pentest findings and findings added by hand start without a severity. Saving asks for one. Until then the text stays in this browser. Before, a forgotten severity was stored as Medium.
- "Save draft and start another" no longer carries the severity of one finding into the next.
- Importing a file into a pentest campaign says how many rows had no severity in the file, or one that is not known, and were saved as Medium, with the first row numbers. These lines come after the rows that failed or were skipped and never hide them.
- Docs: none (the API already required a severity; the form asks where it filled in one before)
