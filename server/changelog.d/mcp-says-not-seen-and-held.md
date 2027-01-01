### Fixed: assistants are told when a finding was not seen lately or is held

- `get_finding`, `list_findings` and the findings of `get_asset` now carry `not_seen_since` for an open finding that later checks did not see, and `held` with the reasons for a finding waiting for its check; `get_finding` also says both in words. Not seen is never presented as fixed.
- The answer for one CVE counts the active findings that were not seen (`findings.not_seen`), and `get_vulnerability` says so in words.
- Docs: server/docs/architecture/vulnerability-page.md
