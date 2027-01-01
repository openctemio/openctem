### Added: an organization sets up its own Microsoft or Google Workspace sign-in

- Owners and administrators prepare the connection on the organization's Sign-in settings: the return address, a ready message for the company's directory administrator, smart paste of the answer, and a test that signs nobody in. An owner turns it on with an authenticator code; a sole owner can set the authenticator up in the same window.
- The platform console has a new Settings, Sign-in page: whether organization owners may set up their own sign-in, and the question an upgrade leaves open about it.
- **Upgrade note:** after an upgrade, a platform administrator answers that question on the console's Sign-in page. Nothing changes until then.
- Docs: server/docs/how-to/set-up-your-organizations-sign-in.md

### Fixed: the sign-in test of a published web or console image

- The test pop-up had no app address in a built image, because the build replaced the running server's `NEXT_PUBLIC_APP_URL` with its own empty value. The test now reads the address when it runs.

The two-factor setup page now says why it is asked when an owner comes from the
turn-on; it no longer says the organization requires two-factor when it does not.

An owner with no authenticator code can finish turning the connection on, or
move to a new phone, from the console: the web server now passes the setup
cookie on those two calls.

"Lost your phone?" is offered to an owner who has no password: the turn-on
answer now says how such an account proves who it is (`first`, `reason`), and
without mail the new phone takes a setup code of the platform administrator.
