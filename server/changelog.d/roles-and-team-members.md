### Fixed: changing roles, adding people to a team and creating a role

- **Members, Change roles** sends only what changed. When the role in the organization is saved and
  the other roles are refused (for example the code was not given), the dialog says what was saved
  and what was not, and the list behind it is read again. Before, it said only that the change
  failed.
- **Teams, Add members** searches the whole organization by name or e-mail, takes several people in
  one press and opens in the search field. Before, it offered the first 100 people of the
  organization, one at a time, and opened in the end date. When a request is refused part way, it
  says who is in and keeps the rest chosen.
- **Roles, Create role** no longer creates a role that allows nothing: the button says what is
  missing. A role that only gives full data access is still possible.
- Docs: web/docs/ui/shared-kit.md
