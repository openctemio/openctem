### Fixed: signing in without a connection

- When the server cannot be reached, the sign-in page says so and keeps the email address, instead of the "Authentication error" page. The step for the authenticator code stays open too.
- When the API is down or restarting, signing in says "The service is not available right now. Try again in a few minutes." instead of "Sign-in failed".
- "Back to sign in" works without a connection and on the error page, and the backup codes of a new authenticator stay on the screen until the sign-in is finished.
- Docs: none (wording only)
