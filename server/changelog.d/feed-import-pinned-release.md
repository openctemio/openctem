### Fixed: feed imports no longer fail when a new release is published mid-run

- A vulnerability feed or program feed import read its chunks from the
  newest ("latest") release. When the publisher released again during a
  multi-minute import, the chunks named by the manifest already read were
  gone from "latest" (HTTP 404) and the whole import was dropped until the
  next run. A run now downloads every file from the release its pointer
  names (`<base>/download/v1-<sequence>`), with "latest" and the mirrors as
  fall-backs. Signature and content-hash checks are unchanged; the address
  is never trusted.
- Docs: server/docs/architecture/feed-transfer.md
