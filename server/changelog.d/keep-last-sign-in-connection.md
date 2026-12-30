### Fixed: the last sign-in connection stays while single sign-on is required

- Deleting or turning off an organization's last working OpenID Connect or SAML connection, or approving a change that does so, is refused with 409 `LAST_SSO_CONNECTION` while the organization requires single sign-on. Turn off "Require single sign-on" first. Nothing changes on a refusal, and a waiting change keeps waiting.
- Turning the requirement on and removing a connection at the same moment can no longer both succeed.
- Docs: server/docs/architecture/sso-authentication.md
