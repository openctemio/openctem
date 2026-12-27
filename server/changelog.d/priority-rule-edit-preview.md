### Fixed: editing an active priority rule shows what it changes before it is applied

- Changing the conditions, the priority or the order of an active rule, or switching a rule on in its form, now opens the same preview as a new rule. The saved rule stays in force until "Apply changes".
- The preview of an edit also counts the findings that leave the rule and get another priority, and takes the other rules into account.
- Closing the rule form by accident (Escape, a click outside, the close button) with unsaved text asks first.
- API: `POST /api/v1/priority-rules/dry-run` takes `rule_id` and `evaluation_order` for an edit and returns `released`.
- Docs: server/docs/architecture/priority-explainability.md
