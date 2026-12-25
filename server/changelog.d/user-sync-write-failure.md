### Fixed: a failed last-login write no longer fails the request

- With sign-in through Keycloak the last login is written once a day. When that write failed, the request ended with an internal error. It now goes on with the account already read, and an account that is not active is still refused.
- Docs: none (error handling of an existing step)
