### Behaviour change: re-verification asks only for a small core unless the organization turns on more

- Only a small core of actions always asks people to confirm their identity
  again (once per 10 minutes, or every time if the organization chose it):
  deleting the organization, ownership transfer and owner invitations, the
  security settings (two-factor requirement, SSO enforcement, IP allowlist,
  allowed domains, the re-verification policy), approving an SSO change, a
  domain's sign-up policy, SCIM group mappings, resetting another member's
  two-factor, offboarding a member or erasing their data, deleting one's own
  account, revealing a stored secret, creating an API key or a SCIM token,
  trust between organizations and support access grants. Making someone an
  administrator or owner, or giving a privileged role, still asks too.
- Every other action that used to ask every 10 minutes (invitations and
  created users, member, team and role changes, integrations and their
  secrets, sensors and enrollment tokens, the secret store, content sources,
  storage, CI and code host settings, connected apps, scope, scan and retest
  approvals, audit export, deleting a service account or a key, leaving an
  organization) is now a "sensitive action", together with the actions that
  were sensitive already (governance settings, finding approvals, closing
  several findings at once).
- Sensitive actions are off for a new organization, for an organization
  that never saved a re-verification policy, and for an organization still
  on the policy it was given when it was created (critical 10 minutes,
  sensitive 1 hour) that nobody ever changed. A policy an owner saved
  deliberately is kept exactly as saved.
- Unchanged: API keys and connected-app (MCP) tokens are still refused on
  every core and sensitive action, every action is still audited (with the
  rule that applied, `step_up.mode = off` included), and sign-in two-factor
  and the organization's two-factor requirement are not affected.
- **Upgrade note:** on upgrade, two kinds of organizations stop being asked
  for the actions listed above as sensitive: those that never saved a
  re-verification policy, and those still on the default they were created
  with that never changed it (no `tenant.step_up_policy_changed` audit
  entry). Every organization whose owner saved a policy keeps it as saved.
  To ask again, an owner opens Settings > Security > Authentication, card
  "Re-verification", sets "Sensitive actions" to every time or a window
  (10 minutes, 1 hour, 4 hours, 8 hours or once per sign-in) and saves
  (`PATCH /api/v1/tenants/{tenant}/settings/security` with `step_up`).
- Data change: migration `step_up_creation_default_sensitive_off` sets the
  stored sensitive rule to off for the second kind of organization (critical
  and routine stay as stored). It reads the audit log once, writes no audit
  entry, runs in batches of 500 organizations and is safe to run again; the
  API does not need to stop. Its down migration changes nothing: afterwards
  the old value cannot be told apart from a deliberate "off".
- Docs: server/docs/architecture/step-up-reauth.md
