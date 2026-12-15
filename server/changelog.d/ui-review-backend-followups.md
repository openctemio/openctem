### Fixed: scan headline counts match the scans list

- `GET /api/v1/scans/stats` counted archived scans (and every status of them) that the scans list leaves out, so the headline numbers on the Scans page were higher than the rows shown. The counts now compile through the same filter builder as the list (`scan.CompileList`: tenant first, archived scans and unsaved quick scans left out), so the two cannot drift.
- Docs: none (the counts now agree with the list the page already documents)

### Fixed: notification text says codes and numbers in plain words

- Server-written notification text (in-app title and body, e-mail and chat) no longer shows raw codes or unformatted numbers: scope target types ("IP address", not `ip_address`), tiers ("intrusive probes", not `t2`), durations ("30 days", not `30d`; "51 hours", not `51h0m0s`), coverage capabilities by name ("Network ownership lookup", not `lookup.asn`), approval tiers ("Peer review"), finding statuses ("in progress"), times ("6 Jan 2027 14:00 UTC") and counts with thousands separators and agreeing nouns ("1,500 hosts", "1 approval"). Shared helpers live in `server/pkg/notifymsg/plain.go`; tests run builder output through `notifymsg.RawTextProblems`.
- The intrusive-duration notice now carries the duration as a nested message (`scope.t2_duration.days` with `days`, or `scope.t2_duration.permanent`); until the web catalog has the new key, the console shows the server's English text for that notice.
- Docs: none (wording of existing notifications only)
