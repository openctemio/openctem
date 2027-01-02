### Fixed: a finding stays open while another tool still sees it

- When several tools report the same problem, it is one finding. A clean scan of the tool that saw it last closed it, although another tool still reported it. The finding now closes only when every tool that reported it no longer does, in whichever order they stop. The rule is the same for scans, CI runs, uploads and connector scans.
- The finding page shows for each source whether it still sees the finding or since when it no longer does. `GET /api/v1/findings/{id}/source-records` has the new field `not_seen_since`.
- A retest that confirms the fix closes the finding only when no other tool still sees it; the timeline names the tools that do.
- When every tool that still runs on an asset no longer sees a finding, and the others have not run there for 30 days, the finding is put on Ready to close with the tools and the date. It never closes by itself.
- **Upgrade note:** no migration. Whether a tool still sees a finding is recorded from this version on, so a finding several tools reported can close later than before: each of them must first run clean once. No stored finding is changed, and nothing closes earlier. Findings older than the per-source records need no backfill: when a second tool reports one, the tool that saw it before is recorded first.
- Docs: server/docs/architecture/finding-closure.md ("A finding several tools report")
