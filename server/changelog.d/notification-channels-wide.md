### Fixed: metric strips span the list, and a channel's layout warning is no longer cut

- A metric strip (Connected, Needs attention, Pending and every other strip of numbers above a list) spans its column at every width, so it ends where the table under it ends; on a 1920 px screen a three-number strip stopped about 250 px short.
- Notification channels: a channel whose message layout needs attention shows a short warning in the Status column ("Message layout uses old variables", "Message layout is not valid") with the full sentence in its tooltip; the edit dialog and the phone card keep the full sentence. The long sentence was cut mid-word in the table.
- Docs: none (layout and wording of existing pages; no behaviour, request or API change)
