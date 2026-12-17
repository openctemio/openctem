### Behaviour change: older organizations close findings in "auto" mode too

- Organizations created before the closing mode existed, and that never
  saved it, read "auto" like new ones instead of "review": a fix a covered
  scan, a confirmed retest or a version change proves is closed by the
  platform instead of waiting in Ready to close. Critical, P0 and KEV findings
  a plain scan no longer sees still wait for a person (unless "Let a covered
  scan close critical findings without review" is on). A saved mode is kept.
- When the closing policy cannot be read, the platform still uses "review"
  (nothing closes on its own).
- **Upgrade note:** no migration. To keep every automatic close as a
  proposal for a person: Settings > Finding lifecycle, "How findings
  close": "Review first" (applies at once; tightening never waits).
- Docs: server/docs/architecture/finding-verification-plan.md
