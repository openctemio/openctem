### Added: groundwork for checking whether leaked keys still work

- An organization security setting, `check_leaked_keys`, off by default. Only
  the organization's owner can change it, with a second factor again; each
  change is audited and the other owners and administrators are told.
- `LEAKED_KEY_CHECK_DISABLED=true` forbids it for every organization. The
  server can never turn it on.
- No scan checks a key yet, and the console does not show the switch.
- Docs: server/docs/architecture/credential-leaks.md
