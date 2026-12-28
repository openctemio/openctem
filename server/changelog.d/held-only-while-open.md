### Fixed: a closed finding is no longer called held

- A finding that was held for a check and then closed kept saying "held" in the answer of the API and in the "Verification" column of the export. It says "unchecked" there now, because nobody checked its match, and keeps its hold reasons. The filter `verification_state=held` lists open findings only.
- A closed finding that is opened again is held again, as before. Messages and tickets are sent as before.
- Docs: server/docs/architecture/held-findings.md
