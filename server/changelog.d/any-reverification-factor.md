### Behaviour change: a scan window override accepts any re-verification factor

- Overriding scan windows no longer needs a code from an authenticator app.
  The person confirms it is them with any way they sign in (a passkey or
  security key, an authenticator code, or their password), through the
  console's usual re-verification dialog. People who sign in with a passkey
  only can now override in an emergency.
- `POST /api/v1/scan-window-overrides`: `totp_code` is optional. With a code
  it is checked as before; without one the session needs a re-verification at
  the critical tier (`403 STEP_UP_REQUIRED` until then).
- The override stays limited to owners and administrators, needs a reason,
  ends within 24 hours, never lifts bug-bounty program windows, is audited
  high and notifies every owner and administrator.
- **Upgrade note:** no migration. Organizations that want every override to
  ask again each time: Settings > Sign-in, re-verification of critical actions
  "Every time".
- Docs: server/docs/architecture/scan-windows.md
