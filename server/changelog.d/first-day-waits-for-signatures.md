### Fixed: the release's first-day check waits until the images are signed

- On a release tag the first-day path of the docs ran the installer as soon as the images were published, while `docker-publish.yml` was still signing them, so the installer refused an image ("signature does not verify") and the release was not created until a manual rerun. The job now waits, up to 40 minutes, until every image verifies with cosign against the tag's publishing workflow, printing which are still unsigned, and fails with a clear message at the limit. Pull request and nightly runs are unchanged.
- Docs: the first-day test page (`server/docs/development/docs-path-e2e.md`) says the tag run waits for the signatures.
