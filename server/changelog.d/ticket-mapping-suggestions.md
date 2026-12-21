### Added: ticket field mapping suggests a source for every field, with a reason

- One suggestion rule serves the field list, the auto-map and fitting a preset. Candidates are ranked by synonyms in the field name (English and Vietnamese, accents ignored), then by how many of the field's options the values fill, then by type. A suggestion never uses data above the mapping's data level.
- Each suggestion shows its source, a short reason, "x of y values matched" for choice fields and the option unmatched values go to, with Accept and Change. Required fields always get one when the name and type make the meaning clear. Optional fields, and fields Jira fills with a default, get one only when it is strong, in a "Worth adding" group.
- The Jira list is grouped: needs you, mapped, worth adding, optional.
- New attributes for tracker fields (data level "summary"): `finding.source_kind` (pentest, red team, scanner, CI, attack surface, configuration, retest, threat intel, other), `finding.environment` (from the asset's environment property or `env:`/`environment:` tags: production, staging, or test for UAT/test/QA/dev) and `finding.asset_systems` (from `system:<code>` and `app:<name>` tags). A coded option list ("APP012/Name") is matched on the code, and a "new system" option is the fallback.
- Value maps may hold up to 1000 entries, so a code and a name fit for each of the up to 500 options kept per field.
- The summary is set once, when the issue is created: presets, suggestions and a mapped title are "create only", so a site that adds its own prefix to the summary keeps it.
- Dry run is described as it works: tickets keep being created with the built-in fields, and the mapping's own fields are only logged until dry run is turned off.
- Docs: https://github.com/openctemio/docs/blob/main/user-guide/connect-jira.md (suggestions, new attributes; docs PR alongside)
