### Added: changes from Jira without a webhook

- A Jira connection has the switch "Changes from Jira". When it is on, OpenCTEM asks Jira every 2 minutes for moves of linked tickets, so an internal console needs no published address and no Jira administrator. With a working webhook it still asks every 15 minutes, as a safety net.
- The connection says how changes arrive and when Jira last answered, or what is wrong and what to do.
- Each Jira change is applied once, in order, whichever way it arrives. A ticket still never closes a finding.
- OpenCTEM recognises its own ticket moves and no longer applies them. Moves by a person count, also when that person uses the connection's own Jira account.
- A finding's history shows each ticket move with the person and the time in Jira, shows OpenCTEM's own moves as its own, and says when a later move counts instead.
- Saving or replacing a webhook secret turns the switch on. A signed message that arrives while it is off gets 200, changes nothing, and the connection says so.
- A wait time from Jira is honoured up to 24 hours (it was cut to 30 seconds above one hour).
- Upgrade: migration `jira_changes_without_webhook` adds four tables and changes no existing row. The switch starts on where a webhook secret is stored and off elsewhere. Changes made in Jira before the upgrade are not taken over. The first rounds are spread over 2 minutes.
- Docs: server/docs/architecture/ticketing-integration.md
