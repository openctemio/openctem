### Security: turning a second person rule off waits 24 hours and needs an owner

- Proof needed to close, the second approver for high-risk automations and AI knowledge, the content install approval and the finding approval levels can only be turned off or lowered by an organization owner, and the change takes effect 24 hours later. Owners and administrators are told and can keep the rule on until then. Turning a rule on is still immediate.
- New `GET`/`PATCH /api/v1/organization/settings/second-person` reads and saves every matter a second person can be asked for. Matters not enforced yet answer `wired: false` and cannot be changed.
- **Upgrade note:** migration 20270101005000 records, for organizations that already chose two-person approval, that the new rules start on. It runs on its own.
- Docs: none (the settings page that uses this comes in a later change)
