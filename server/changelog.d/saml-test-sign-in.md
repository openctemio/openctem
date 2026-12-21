### Added: test SAML sign-in before turning it on

- Platform administrators can run a SAML sign-in test from the console with the identity provider values they are about to save. The test runs every check a real sign-in runs and reports who signed in, their domain and whether the identity provider sends a permanent user id, or which check refused the response.
- A test never signs anyone in: no session, account, membership or identity link is created, and it works while the connection is off or its change waits for the owner's approval.
- The test token works once, for 10 minutes, and never goes in a URL; only the administrator who started a test can read its result.
- Docs: server/docs/architecture/saml-sso.md
