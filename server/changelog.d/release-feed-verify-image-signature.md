### Changed: Release feed: check each image's signature before recording its digest

- The release feed build and the release cut now verify each component image's cosign signature against that component's own release workflow (at the release tag) before recording its digest. An image that fails the check is not recorded: the feed build fails and the previous feed stays published, and the cut stops with the image named.
- Docs: server/docs/architecture/version-check.md, server/docs/rfcs/RFC-037-versioning-and-release-train.md
