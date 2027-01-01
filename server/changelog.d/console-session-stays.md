### Fixed: an open admin console session stays open during a temporary sign-in pause

- A temporary sign-in pause on an account no longer ends an administrator's open console session. Signing in to the
  console through an identity provider also works during a pause, as it already does on the main sign-in page.
- Suspending, deactivating or removing the account still ends console access on the next request.
- Docs: server/docs/specs/sign-in-with-the-right-password.md
