### Changed: set up single sign-on on one page of the console

- An organization's SAML or OpenID Connect sign-in is set up in numbered steps on one page: pick the provider, copy the addresses, add its details, test, turn on.
- **Test sign-in** opens the identity provider in a separate window that has no link back to the console, and shows who signed in or which check refused the response. **Turn on** unlocks when the test passes; **More > Turn on without testing** is always there.
- The console service now reads `NEXT_PUBLIC_APP_URL` (the same value as the API's `APP_URL`): it is the only address the test may post to. The compose file sets it. Without it the test says so and posts nowhere; everything else keeps working.
- With the app on https, a test needs a provider sign-in address that is https as well. Saving, turning on and signing in are unchanged.
- Docs: server/docs/architecture/saml-sso.md
