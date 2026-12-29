### Fixed: one browser tab no longer disturbs the others

- Signing out in one tab closes the other tabs of that browser too, also a tab
  that was asleep and a page opened again with the Back button. When a session
  ends by itself, the other tabs open the sign-in page and say why.
- After switching organization, buttons and menus follow the role in the new
  organization at once, in every tab.
- One person's switch of organization no longer makes other people's requests
  wait when their session is renewed in the same moment.
- A page that could not be read because another tab changed the organization says
  "Not loaded" and no longer "Not saved".
- Upgrade: nothing to do. A tab opened before the upgrade has the new behaviour
  after it is loaded again.
- Docs: web/docs/organization-switch.md
