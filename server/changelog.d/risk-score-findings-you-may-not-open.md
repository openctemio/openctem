### Added: the risk score says when it counts findings you may not open

- An asset has one risk score for everybody, and it also counts published pentest findings. When a person may not open some of them, "Why this score" now says "The score also counts findings you may not open", and `GET /api/v1/assets/{id}/risk` returns `counts_hidden_findings: true`. The score itself does not change.
- Docs: server/docs/architecture/asset-risk-score.md, server/docs/architecture/authorization-matrix.md
