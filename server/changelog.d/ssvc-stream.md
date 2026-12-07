### Added: CISA SSVC exploitation values feed the emerging-threat alerts

- The vulnerability release's signed intel manifest can carry a new `ssvc` stream (the SSVC decision points of the CISA ADP container of each CVE List record). The importer applies it when it is newer than the copy held, refuses a truncated one, and leaves the copy as it is for an older release without the stream.
- Emerging-threat scoring counts CISA's exploitation value: `active` as exploited (shown "exploited (CISA SSVC)", 40 points like an in-the-wild report) and `poc` as a public proof of concept (20 points). A rise to `poc` or `active` on a tracked CVE writes an `ssvc_raised` event; the first apply of the stream writes none.
- Migrations `20261207110622_vuln_ssvc` (new empty tables `vuln_ssvc` and `vuln_ssvc_state`, one column with a constant default on `vuln_event_state`, the new event kind added NOT VALID) and `20261207110624_vuln_ssvc_kind_validate`. No upgrade step; no API stop needed.
- Docs: none (internal feed; described in server/docs/architecture/intelligence-feeds.md)
