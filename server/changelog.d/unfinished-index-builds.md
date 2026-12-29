### Fixed: an index build that was cut off during an upgrade is finished by the next one

- An upgrade that stopped while it built an index left the index unfinished. After the documented
  repair the migration was recorded as done, but the index stayed unusable: pages stayed slow, and
  a unique index did not protect its rows as intended. Now the next `up` drops the unfinished index
  and builds it again, without `force`.
- A unique index that cannot be built because of duplicate rows names the index, the table and the
  columns. The values are never shown.
- **Upgrade note:** the end of `up` and `server doctor` now name indexes that an earlier upgrade
  left unfinished, with the statement that repairs each one. This does not fail the upgrade.
- Docs: server/docs/deployment/safe-deploy-and-migrations.md
