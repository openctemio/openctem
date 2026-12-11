### Fixed: approving an access request from a person with no account

- Approving the access request of a person who has no account yet (the usual case) failed with a server error, so the request stayed pending. A repository "user not found" error did not match the user-not-found check; every not-found error for users now matches both checks. A real failure now says that the request is still pending.
- With sign-up closed and access requests on, the sign-in page shows "Need access? Request access" and the closed sign-up page offers Request access, so the request form no longer has to be typed in by hand.
- Docs: server/docs/architecture/user-onboarding.md
