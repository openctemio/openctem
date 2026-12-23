### Fixed: an invitation is not lost on the way through sign-in

- The sign-in page opened from an invitation says for which address the invitation is, that only the account for this address can accept it, and to sign in with another address or single sign-on if that is what you usually do.
- A person in several organizations comes back to the invitation after signing in, instead of choosing an organization first. Single sign-on with SAML comes back to it too.
- After creating an account from an invitation, the sign-in page says that an account that already existed for this address keeps its password.
- When the account does not match, the invitation page also says to ask for an invitation to the address you use.
- Docs: server/docs/development/auth-scenarios.md
