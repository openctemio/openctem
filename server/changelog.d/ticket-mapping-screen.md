### Changed: ticket field mapping editor is one screen with one checklist

- The header reads "Project SEC, type Finding" with the status in plain words and a Dry run badge. It no longer repeats the type ("CTEM Finding Findings").
- Toolbar: Check, Reload from Jira and Publish. Export, Import, Check for Jira changes, Dry run, Discard draft and Delete (with its confirmation) are in one "More actions" menu, a bottom sheet on a phone.
- One compact "N fields need you" checklist replaces one red line per required field. Each line offers its fix: the suggestion (Accept / Change), Map when nothing fits, or the three fixes of a field the data level leaves empty. "Accept all" takes every suggestion at once.
- The Jira field list has a Show filter (all, needs you, mapped, worth adding, optional, with counts). Type icons now cover text areas, links and user lists. Parent is listed only where Jira requires it (sub-task types). "Template row" is now "Add a template", with a hint.
- Docs: https://github.com/openctemio/docs/blob/main/user-guide/connect-jira.md (editor layout; docs PR alongside)
