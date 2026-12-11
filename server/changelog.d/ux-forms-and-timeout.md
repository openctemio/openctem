### Fixed: the workflow step timeout keeps what is typed, and dialogs show form errors one way

- Console: the step timeout of a workflow (on the canvas node and in the side panel, now one editor) accepts what it shows ("2h", "90m", "1h 30m", a bare number of seconds) and is read when the field is left, never per keystroke; typing "2h" no longer ends as ten hours. Text that is not a duration, or is outside 1 minute to 24 hours, says so and keeps the old value.
- Console: Connect Jira, Designate a crown jewel, New business service, New business unit, New proxy pool, New wordlist and Add sensor product show a translated error under each missing field (all at once) instead of the browser's own English bubble, a toast in the corner, or a Save button that is disabled with no reason; a test refuses a new dialog form that relies on the browser's own validation.
- Console: adding a role to a team now says what the role lets members do and that it adds to each member's own organization role, and each role bound to a team shows what it grants.
- Docs: none (correctness fix of existing pages)
