### Fixed: texts now match what the product does

- Assignment rules: the console said lower priority numbers are checked first. The server checks higher numbers first, and still does; the texts now say so. Rule order is unchanged.
- Attack surface monitoring no longer shows the "Certificate checks of lookalike domains" switch: nothing acts on it yet, because the platform makes no certificate lookups for lookalikes. The stored value is kept and shows again when the checks exist.
- Coverage notices for a paused path discovery no longer point to a switch in the scope settings, which the console does not have. They say an owner turns it on with `PUT /api/v1/scope/settings` and `path_discovery` set to true.
- Single sign-on (SAML) sign-in that is refused because the address has a password account no longer sends the person to a link that does not exist. The sign-in page says to ask an administrator, and does not say an account exists.

- Docs: server/docs/architecture/easm.md (lookalike certificate setting), server/docs/architecture/access-control-rules.md (rule priority)
