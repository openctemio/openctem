### Fixed: an unknown query value names its field, the console says platform owner, and a new organization's first owner gets the right mail

- API: a query problem for an unknown value carries `field` (the schema field) and, when no allowed value is close, offers the allowed values as suggestions; the console then reads "Not a value of severity. Try: critical, high, medium, low, info, none."
- API and console: a change that needs a second approval says "Another platform owner must approve this change first."; the console calls the role "platform owner" in every message (no "super admin" beside "platform owner").
- Email: the set-password mail of an organization's first owner (an approved access request, or an organization a platform administrator created) says the administrator of the installation created the organization for them and made them its owner, instead of "An administrator of <organization> created an account for you".
- Docs: none (wording of existing messages; the new `field` on query problems is in the generated API reference)
