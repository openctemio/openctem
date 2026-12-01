### Behaviour change: scan commands follow the scan approval mode

- While an organization's scan approval mode is On or Strict, `POST /api/v1/commands` with type `scan` answers 409 `SCAN_APPROVAL_REQUIRED`. Run the scan from Scans and submit it for approval, or start an emergency run. With approval Off nothing changes.
- Docs: server/docs/architecture/scan-approval.md
