### Fixed: the configuration check reports removed settings

- `server -check-config` answered "valid" for an environment the server then
  refused to start with, because a setting of a removed feature was still set.
  It now reports the same error as the start.

Docs: server/docs/configuration/environment-variables.md
