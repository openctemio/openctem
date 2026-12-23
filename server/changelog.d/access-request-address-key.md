### Security: the address of an access request is stored with a keyed hash

- A request for access keeps a hash of the sender's address for the hourly limit. The hash is now keyed with the installation's encryption key, so the address cannot be found by trying all of them. Requests stored before keep their old hash; the hourly count starts again once after the upgrade.
- Docs: none (the limit does not change)
