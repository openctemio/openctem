### Behaviour change: an exclusion that closes findings waits when its author does not see everything it matches

- When a member who sees only part of the assets marks one exact name or address "Not ours" or "Retired" for good, and it matches no asset they can see or also one they cannot, the exclusion waits for approval by someone with access to all assets. The administrators and the people who can approve it get one notice. One that matches only assets they see takes effect as before, and so does one that only stops scans.
- Changing an exclusion in effect into such a one, or activating it again, needs access to all assets.
- **Upgrade note:** exclusions already in effect stay in effect. An API key never has access to all assets, whoever created it, so a script can get `status: pending`; approve the exclusion in the console. Decide what waits before going back to an earlier version, which puts it into effect.
- API: `needs_full_access` on scope exclusions and on each result of a bulk add, `closing_waits` in the bulk preview.
- Docs: server/docs/architecture/authorization-matrix.md
