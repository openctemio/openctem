### Fixed: a CI trust no longer adds a scope entry for a repository its wider pattern already covers

- A CI trust that names both a namespace and a repository under it (for example `git.example.com/team/*` and
  `git.example.com/team/sub/app`) now keeps one Repository entry, for the namespace. The narrower pattern is shown
  on the trust as "Inside git.example.com/team/*", and a verified pipeline from that repository is recorded on the
  namespace's entry, so the misleading "No verified pipeline yet" on a redundant entry is gone.
- Existing redundant entries the trust created are retired on the trust's next save or its next verified pipeline
  run, only after the namespace's entry is in effect, so no repository leaves scope. Entries a person created are
  never touched, and exclusions are unaffected. Removing the namespace from the trust brings the repository's own
  entry back in the same save. No migration; the dry run (`ci-trust-scope-plan`) reports the new `covered` outcome.
- Docs: server/docs/rfcs/RFC-054-scope-model.md
