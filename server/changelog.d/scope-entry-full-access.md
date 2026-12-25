### Security: changing a scope entry needs access to what it covers

- A member who sees only part of the assets can change, activate, lift or remove a scope target or an exclusion only when it is one exact name or address that matches an asset and they see every asset it matches. Wider entries, and exact ones that match nothing yet, need someone with access to all assets. For an exclusion this includes the assets it leaves out by another name. They can still correct a target they requested while it waits for approval, or delete it to take the request back; deactivating it answers 409 `SCOPE_REQUEST_DELETE_INSTEAD`.
- The console turns the control off with that reason, and asks before it lifts an exclusion. Lifting can be undone.
- An exclusion in effect is lifted, not removed: lifting keeps it, so it can be put back. "Remove from the list" deletes an exclusion that is no longer in effect or never was. The API is unchanged.
- An API key never has access to all assets, whoever created it: a script that changes or removes wider entries gets 403. Do that in the console.
- A count on the scope page that could not be read says "Not measured" instead of staying empty.
- Targets of a private program are changed only by people who can see them. A scope check gives the same answer for every typed name that is not one of your assets.
- API: scope targets, exclusions and provider groups carry `change_access`; a refused change answers 403 `SCOPE_ENTRY_NEEDS_FULL_ACCESS`.
- Docs: server/docs/architecture/authorization-matrix.md
