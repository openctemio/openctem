### Fixed: a group approval notice counts what was approved, and a notice names a finding in the reader's language

- When an approver leaves a finding out of a group exception and approves the rest, the requester's notice now says how many findings were approved and how many were left out ("2 findings approved, 1 left out"). Before, it gave the number asked for. A finding skipped because it had already changed while the group waited is counted apart as well.
- Approval requests, reminders and decision notices shown in Vietnamese no longer keep the English "on" between a finding's title and where it is ("... trên app.example.com:443"). The e-mail and the API's English text are unchanged.
- No change to who is told: the same people, under the same data scope checks.
- Docs: server/docs/architecture/finding-display-title.md
