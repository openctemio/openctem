### Security: the web session token stays in its httpOnly cookie

- The web's session refresh no longer returns the access token in its response body, and the browser keeps no copy of it. The browser store holds only the signed-in user and the session expiry; tabs share a refresh by announcing that summary, not a token.
- Every browser request, file uploads included, goes through the same-origin proxy, which adds the token from the cookie on the server side. Sign-in, refresh, sign-out, two-factor setup and single sign-on are unchanged for users.
- Docs: web/docs/security-architecture.md
