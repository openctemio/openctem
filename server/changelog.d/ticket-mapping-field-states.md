### Fixed: ticket field mapping shows one state per Jira field and checks the spec on screen

- The editor checks the mapping on screen after every change, after a reload and after suggested rows are added. The field list and the problem list come from the same check, so a field shown as mapped is no longer reported as unmapped until **Check** is pressed. `POST /api/v1/integrations/ticket-mappings/{id}/verify` takes an optional unsaved `spec` in the body and returns `field_states` next to `issues`. Nothing is stored. The tracker metadata for these checks is reused for 30 seconds per tenant and mapping.
- Every Jira field is in exactly one state: mapped (shows the source), set automatically (project, issue type, the title as summary, a Jira default such as "Jira default: Medium") or needs you (with a Map button).
- A required field whose only source is above the data level is now an error (`required_minimized`) instead of a warning: Jira would get it empty and refuse the issue. The fixes are the description template (allowed at the summary level), sending more data (a confirm lists the extra values sent) or another source. Suggestions never pick a source above the data level.
- The summary defaults to the finding or task title, cut to 255 characters at a word boundary. The "no summary row" note is gone.
- Jira field names are trimmed and NFC-normalised for display and matching.
- The mappings list: each card is one link to its editor with a visible Edit, and the status reads "Draft, not published", "Published v2" or "Published v1, changes not published".
- Docs: https://github.com/openctemio/docs/blob/main/user-guide/connect-jira.md (field states and the data-level fixes, docs PR alongside)
