### Added: the platform switches to the relay when it cannot reach the feed

- When the platform cannot reach the vulnerability feed and a relay sensor was
  added with the command of the platform host, feed delivery switches to relay
  by itself. It writes a critical audit entry and tells the administrators. It
  never switches against a later choice of direct delivery, or for a file that
  was fetched and refused. Relay sensors added before this release do not
  trigger the switch: choose relay under Feed delivery.
- A relay token no longer puts an installation that already imported the feed
  into relay mode.
- A new relay starts working within seconds. Until the first import works it
  is tried every two minutes; a platform that fetches the feed itself slows to
  every 20 minutes after an hour of failing. Saving the delivery setting makes
  the next import run at once.
- A feed that worked before does not switch because the feed server answers
  with an error.
- The administrator status of feed delivery now names one state, its reason,
  the sensor concerned, the progress and when the next try is.
- Docs: server/docs/rfcs/RFC-142-feed-relay.md
