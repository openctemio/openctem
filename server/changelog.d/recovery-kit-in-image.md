### Fixed: the installer writes the recovery kit

- The published server image has the `recovery-kit` command, which was missing since v0.32.0, so `./install.sh` writes the recovery kit and `./openctem recovery-kit create`, `verify` and `extract` work. Before, the installer ended with a warning and named what to back up by hand.
- **After the upgrade:** write a kit with `./openctem recovery-kit create` and keep it off the server.
- The server archives have the commands `finding-practice`, `finding-source-backfill` and `compliance-checks`, as the image does.
- Every release is now tested by deleting the keys of an installation and restoring them from its kit before it is published.
- Docs: server/docs/deployment/recovery-kit.md
