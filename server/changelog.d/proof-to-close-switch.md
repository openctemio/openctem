### Behaviour change: closing a critical finding by hand needs only a note by default

- New setting "Proof needed to close" in Settings > Finding lifecycle
  (`proof_to_close` in `GET/PUT /api/v1/organization/settings/closure`):
  "A note is enough" (`none`, the default), "Proof for critical findings"
  (`critical`) or "Proof for high and critical findings" (`high`, the rule
  before this change).
- With the default, a person who may verify fixes closes a critical, P0, KEV,
  high or P1 finding with a note. The close is recorded as "Closed without
  proof" (attested), a re-check is queued where one exists, and a re-check
  or later scan that still finds the issue reopens it. Before, such a close
  needed a retest that confirmed the fix or a second person's checklist.
- Permissions are unchanged: a close still needs "Verify findings" and a
  note. The organization's closing mode, Ready to close and the automatic
  closes are unchanged. Lowering the level asks for a recent sign-in, is
  audited high and tells owners and administrators; raising it applies at
  once.
- **Upgrade note:** no migration; organizations read "A note is enough"
  until they choose. To ask for proof again: Settings > Finding lifecycle,
  "Proof needed to close": "Proof for high and critical findings".
- Docs: server/docs/architecture/finding-status-lifecycle.md
