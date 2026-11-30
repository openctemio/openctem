### Fixed: parallel requests can no longer create more than one first team

- Creating the first team and `POST /tenants` now take a per-person lock and count the person's teams (and, for `POST /tenants`, owned organizations against `orgs_per_user`) inside the creation transaction, so parallel calls create exactly one first team. The first-team call also checks `orgs_per_user` and spends its refresh token before it writes, instead of after. The `orgs_per_user` default is unchanged.
- **Upgrade note:** none. A first-team call that fails after the token was spent asks the person to sign in again.
- Docs: none (no user-visible setting changed)
