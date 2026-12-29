### Fixed: a mapping with a missing version row still opens

- Ticket mappings: reading a profile whose published or draft version row is missing returned 404 for the whole profile. It now returns the profile with the missing version numbers in missing_versions; saving a draft writes the draft row again.
- Import mappings: a missing latest version row returned 404 for the mapping. The detail now returns the mapping with latest_missing and the newest stored version, and a new version can be saved (it continues the numbering as a confirmed identity change). A version asked for by number is still 404.
- Docs: architecture pages for ticket field mapping and import mappings describe the missing-row behaviour.
