### Fixed: an account profile or preferences save no longer undoes a concurrent sign-in change

- Saving your name, phone, picture or preferences wrote back the whole account row read at the start of the request. A save that overlapped a password reset could put the used reset link back in force until it expired, and one that overlapped an e-mail verification could mark the address unverified again. The two saves now write only their own columns.
- Docs: server/docs/architecture/user-two-factor-authentication.md
