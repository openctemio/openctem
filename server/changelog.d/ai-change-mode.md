### Changed: AI applications: one decision that knows where a change is confirmed

- The decision about changes made through a connected AI application now takes a
  change mode for each connection, a fixed list of what no setting moves off the
  OpenCTEM page, and the organization's choice as the limit.
- Nothing behaves differently: every connection keeps confirming on the OpenCTEM
  page, and no setting, page or API changes that yet.
- A migration adds two columns to the connections table with those defaults.
- Docs: server/docs/specs/ai-acts.md
