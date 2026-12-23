### Added: optional second approval for private networks and platform roles

- Installations with several platform owners can turn on a rule that opening a private network range to every organization's connections, and giving an administrator a platform role, need another platform owner's approval of exactly that change. The switch is in the console under Security > Approvals ("Also ask for private networks and platform roles"). It is off after an install and after an upgrade: nothing changes until an owner turns it on, and the approvals that exist today stay as they are.
- Turning it on needs another platform owner who can approve. Turning it off needs that owner's approval too; with one owner left, the single-owner rule applies, so nobody is locked out. A setting that cannot be read counts as on.
- A range that lies inside the ranges open now (one or several together) and a role that allows strictly less than the administrator already has never ask. Closing a range and taking a role away never ask.
- Whatever the setting, the other administrators are now told which ranges were added or removed, as well as the person and role of a grant, and the reason.
- Docs: server/docs/architecture/platform-console.md, server/docs/specs/optional-second-approval.md
