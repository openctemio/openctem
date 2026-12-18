### Behaviour change: self-approvals accept any re-verification factor

- An owner approving their own request (a finding decided alone, a group
  exception, a suppression rule, a scope entry, an exposure disposition) no
  longer needs a code from an authenticator app. The person confirms it is
  them with any way they sign in (a passkey or security key, an authenticator
  code, or their password), through the console's usual re-verification
  dialog. People who sign in with a passkey only can now approve their own
  request when they are the only approver.
- Changing sign-in methods (linking, confirming a pending link, unlinking)
  is unchanged, by design: each still needs explicit confirmation and a code
  (or the password) entered at that moment; a recent sign-in or step-up does
  not count.
- API: `code` (finding self-approval), `totp_code` (scope entry, exposure,
  suppression) are optional. Without one the
  session needs a re-verification at the critical tier (`403 STEP_UP_REQUIRED`
  until then). The scan window override answers `STEP_UP_REQUIRED` the same
  way.
- Unchanged: the same tier (the organization can ask every time or once per
  10 minutes, never less), the same audit events, only the people who may
  approve their own request, and a refusal when no re-verification is
  configured.
- Docs: server/docs/architecture/step-up-reauth.md,
  finding-status-lifecycle.md
