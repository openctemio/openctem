### Security: image signatures are checked with cosign 3.1.7

- The installer checks image signatures with cosign 3.1.7 (was 3.1.3), and our releases are signed and verified with the same version. cosign 3.1.6 fixes four advisories in how signatures are verified. The signatures of earlier releases still verify.
- An installation that mirrors the cosign image must mirror `ghcr.io/sigstore/cosign/cosign:v3.1.7`, or keep its own with `OPENCTEM_COSIGN_IMAGE`.
- Docs: server/docs/deployment/docker.md
