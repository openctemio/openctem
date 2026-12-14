### Fixed: settings dialogs say what is missing, example values read as hints, and /settings/scanning opens

- New pool and Upload template keep their button pressable: pressing it on an unfinished form marks the field and says what is missing there (a pool that is on needs a proxy; a template needs a type, a name and content), instead of a button disabled with no reason.
- Example values in empty fields read as hints ("e.g. semgrep") in Add tool, Upload template and the proxy list, in English and Vietnamese.
- /settings/scanning opens the Settings index; /insights, /pentest and /about open their first page. These paths answered "Page not found".
- Members: for a person who may not add or invite, the two disabled header buttons stay in one row.
- Docs: none (defect fixes; no documented behaviour changes)
