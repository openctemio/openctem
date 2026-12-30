### Fixed: phone list cards no longer end in a blank line

- The shared list card on a phone (below 768 px) drew an empty line when a row had no field to show (seen on Programs for a program locked until its terms are accepted). A card with nothing to show now has no field line, and an empty value (none, blank, a lone dash or the empty mark) never takes a field place.
- A column the page marks as a fact the card must keep now shows its label and the shared empty mark when it has no value, instead of disappearing.
- Programs: Max tier of a locked program and a missing platform show the shared empty mark instead of a bare dash.
- Docs: none (presentation of existing list pages; no behaviour or API change)
