### Fixed: the Scope pages say what really happens to Not decided assets

- On your own sensors, and on a self-hosted install, Not decided assets get
  full checks under the Low-impact setting. The pages said "light checks
  only". They now say what applies per kind of sensor. What scans do did not
  change.
- `GET /api/v1/scope/settings` has a new read-only field `not_decided_scans`.
- `POST /scope/check` no longer calls a public target without an entry a
  private target: its `via.kind` is `undecided`.
- The overview no longer says that scans run only on what is in scope.
- Removing a scope entry mentions approval only when approvals are on.
- Docs: server/docs/how-to/mark-out-of-scope.md
