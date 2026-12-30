### Security: an organization's sign-in proves only what was shown

- An account without a password or authenticator code now approves a sensitive
  action only after a sign-in the person was asked for in the last 10 minutes,
  not merely with a new session. With Google Workspace, which does not ask again
  on request, turn on the authenticator code for such accounts.
- A provider's profile answer must name the same subject as its identity token.
- A person removed from an organization is no longer admitted again by signing
  in; invite or add them, or let directory synchronisation do it.
- A domain flagged "Claim conflict" (held by more than one organization) no
  longer counts as proved. People of such a domain who are not yet linked to
  their account may be refused, as may Google Workspace sign-ins where the
  provider lists no allowed domains, until the administrator removes the wrong
  claim.
- Docs: docs/architecture/sso-authentication.md, docs/architecture/sensor-pairing.md
