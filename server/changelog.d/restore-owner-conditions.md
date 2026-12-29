### Security: clearer limits on restoring an owner and on password links from the console

- For 7 days after an owner of an organization was blocked in the console, **Recover ownership** needs
  the approval of somebody else who was a platform owner before the block. When there is nobody, it is
  refused until then and the message says until when (`OWNER_BLOCKED_RECENTLY`); unblocking the owner
  restores the organization sooner. An owner who never set a password does not count, nor one the organization suspended itself.
- A new owner's email address and first password link can be replaced only while nobody else has used
  the organization (`ORGANIZATION_IN_USE`). Otherwise block that account and recover ownership.
- **Copy reset link** is refused for 7 days after email was turned off. Installations that never had
  email are not affected.
- No migration; the upgrade changes no data.
- Docs: server/docs/architecture/user-onboarding.md, server/docs/architecture/platform-console.md
