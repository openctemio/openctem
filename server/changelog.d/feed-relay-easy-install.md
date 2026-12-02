### Added: a feed relay sensor in one step

- A relay enrollment token now designates its sensor as a feed relay when it enrolls and reports
  `feed.relay@1`, on every installation (at most three relays; past that the sensor is enrolled, not
  designated, and Console > System > Feed delivery names it). Each designation writes a critical admin
  audit row with the token's reason. A new installation still starts in relay mode; an existing one keeps
  its mode.
- A relay on another host: `./openctem relay-command` (compose) or `bootstrap-admin sensor-token
  -feed-relay -print-run-command` prints one block to paste on that host, with a fresh 30-minute
  single-use token, the platform URL and the job signer's public key, all read on the platform host. The
  signer key never comes from the API.
- Docs: server/docs/rfcs/RFC-142-feed-relay.md (§2.6), server/docs/architecture/feed-transfer.md,
  server/docs/deployment/docker.md
