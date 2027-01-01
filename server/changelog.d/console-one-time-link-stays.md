### Fixed: the console keeps one-time links and backup codes on screen until you close them

- "Create first owner" (and "Change invitee" for a new person) closed itself once the organization had its owner, taking the one-time set-password link with it on an installation that cannot send email. The dialog now stays until you close it.
- The same happened to new backup codes when they were the last thing needed to open the console. They now stay until you confirm you saved them.
- If you lost an owner's link: open the organization, Members tab, and choose New setup link next to that owner. It makes a new link and the earlier one stops working.
- If you lost backup codes: open My security keys and choose Generate new codes. The earlier codes stop working.
- Docs: server/docs/architecture/user-onboarding.md
