### Security: a scan export never carries a credential

- `GET /scans/{id}/export` now masks every credential-looking `scanner_config` value (`********`) for every caller. Before, members who may edit scans got the stored values in the file. Scans can no longer be saved with credentials, so only scans stored before that rule are affected. Writers still see the values on the scan itself; an imported export needs its secrets entered again.
- Docs: server/docs/architecture/sensors.md
