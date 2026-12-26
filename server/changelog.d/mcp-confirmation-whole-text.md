### Security: the page that confirms an AI application's change shows all of it

- A comment of 4000 characters fits on the confirmation page in every script, with the line that says whether the campaign's client will read it. A change that cannot be shown in full is refused.
- The page offers Confirm only when it can show the application's text and the visibility as separate fields. Otherwise it offers only Refuse.
- Migration `mcp_confirmation_summary_size` lets a pending confirmation store longer values.
- The heading says that it is a comment; who can read it is shown as its own field.

Docs: server/docs/architecture/mcp-authorization.md
