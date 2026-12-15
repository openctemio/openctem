### Fixed: re-running the database roles script no longer drops the API's table privileges

- The least-privilege roles script (`deploy/postgres/least-privilege-roles.sql`) runs on every `up`, also
  while the API is connected. It revoked every table privilege of the app role and granted them back in
  separate statements, so a running API could fail with "permission denied" for a moment (a fresh install
  lost its first vulnerability bundle import this way), and the app role briefly held write on the
  console's identity tables until the console section took it back. The grant sections now run as one
  transaction: other sessions see the privileges before or after the run, never in between.
- Docs: server/docs/deployment/database-roles.md
