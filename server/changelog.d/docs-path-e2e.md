### Added: the documented first day is tested before every release

- A new CI job runs the quickstart of the public docs on two throwaway hosts: the one-command
  install from the release's docs snippets, the first administrator, organization and owner, a
  scope entry, a sensor paired with the console's Add sensor command (approved with the
  fingerprint pick and an authenticator code, then trusted), and a Web scan of a test page. It
  checks install under 5 minutes, sensor online under 3 minutes, a completed or partial run with
  only expected reasons, and at least one asset.
- On a release tag it is a gate: the GitHub Release is not created when the first day fails. The
  timings are published with the release as `first-day-vX.Y.Z.json` (listed in the signed
  `checksums-sha256.txt`). It also runs nightly on develop and, report-only, on pull requests that
  change the Compose bundle, the sensor templates or the snippet renderer.
- Docs: server/docs/development/docs-path-e2e.md
