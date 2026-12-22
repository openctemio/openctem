### Added: one Campaigns page

- Campaigns is one entry at the top of the sidebar: Test (pentest) and Fix (remediation) campaigns in one list, with tabs Active, Planned and Closed, filters Kind and Type, and the columns Campaign, Kind, Stage, Window, Progress and Lead. It is shown with either `pentest:campaigns:read` or `findings:remediation:read`, and lists only the kinds the person may read.
- New campaign asks what you want to do (Test or Fix), the type, a name and dates, then opens the new campaign's page. Only kinds the person may create are offered.
- The old list pages redirect (308): `/pentest/campaigns` to `/campaigns?kind=test`, `/remediation/campaigns` to `/campaigns?kind=fix`, `/pentest` to `/campaigns?kind=test`. Campaign pages keep their addresses. "Pentest campaigns" left Validation and "Campaigns" left the Remediation tabs.
- A pentest campaign's More menu now also has Export findings (Excel), Duplicate and Delete, which were row actions of the old list.
- Docs: server/docs/architecture/campaigns.md
