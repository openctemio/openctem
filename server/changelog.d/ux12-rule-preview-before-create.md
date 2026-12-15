### Changed: creating a priority rule shows what it changes first

- Prioritization > Priority rules: Create on a new rule that would be active opens the preview of the findings it re-prioritizes before anything is saved. From there the rule is created active ("Create and activate"), saved switched off ("Save as inactive"), or the person goes back to the form. A new rule used to be active the moment it was created, and the test run existed only afterwards.
- Unchanged: a rule whose Active switch is off in the form is saved at once, as is an edit of an existing rule; the preview is the same evaluation as "Test run".
- Docs: none (one step in a dialog; the API and the rule model are unchanged)
