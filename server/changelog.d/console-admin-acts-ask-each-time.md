### Security: changes to platform administrators ask for a code each time

- Creating, promoting, changing or deleting an administrator, resetting their credentials, the emergency-access test, unbinding the identity provider, giving or taking a platform role and removing a security key no longer accept the five-minute step-up window: each asks for a new authenticator code or security-key confirmation. Renaming your own security key now needs a recent confirmation.
- New administrator with a platform role is one request and one code. If the role cannot be given, nobody is created; a role that needs a second approval is refused with `409 ROLE_NEEDS_APPROVAL` and is given afterwards on Roles.
- Docs: server/docs/architecture/platform-console.md
