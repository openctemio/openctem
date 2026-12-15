### Fixed: the image signing job checks out its provenance action

- The release's image signing job ran the repository's own provenance action before any checkout, so it stopped after signing: no provenance or SBOM attestation and no Docker Hub copy for v0.32.0. It now checks out the action first, and Workflow Lint refuses any job that uses a local action before a checkout.
- Docs: none (CI only)
