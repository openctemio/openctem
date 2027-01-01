### Added: an organization switch for checking whether leaked keys still work

- Settings > Leaked credentials has "Check if keys work", off by
  default. Only the organization's owner can change it, with a second factor
  again; each change is audited and the other owners and administrators are
  told. No scan checks a key yet.
- `LEAKED_KEY_CHECK_DISABLED=true` forbids it for every organization. The
  server can never turn it on.
- The security overview shows whether it is on. The Leaked credentials
  settings page now shows even with the credentials module off.
- Docs: server/docs/architecture/credential-leaks.md
