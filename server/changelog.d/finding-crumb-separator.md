### Fixed: a finding's breadcrumb and tab title no longer use a dot separator

- Finding page: the breadcrumb and the browser tab title read "CVE-2024-21538 (cross-spawn)" instead of joining the CVE and the package with a middle dot. This was the last separator glyph in the web app's source, so the separator check's list of files still being cleaned is now empty.
- Docs: none (wording of an existing breadcrumb; no behaviour or API change)
