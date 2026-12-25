### Fixed: the console says what is missing before it asks for the reason and the code

- **Social login and CAPTCHA.** A missing client ID, client secret, site key or secret key is said at its field and Save stays off. It was refused only after the reason and the code. A new client ID asks for its own secret.
- **Social login** advises the test in the question when a client nobody tested is about to be offered on the sign-in page.
- **Admin sign-in.** When the issuer has a private address that is not open, or its name does not exist, the message says so and names Settings > Private networks.
- **Request access** and the page of people who wait for an organization promise no email on a server that cannot send any.
- **About** in the console shows the build of the running console, not the one of the open tab.
- API (additive): the error codes `IDP_HOST_NOT_FOUND` and `IDP_HOST_BLOCKED` of `PUT /admin/platform-idp`; the console serves `GET /api/v1/admin/web-version` to a browser with a console session cookie.
- Docs: server/docs/rfcs/RFC-037-versioning-and-release-train.md
