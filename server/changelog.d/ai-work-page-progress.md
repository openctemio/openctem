### Changed: AI work says what is happening

- The page of an AI work gives the findings being asked and those in line as two numbers, names up to 5 of those being asked, and says how many answers a minute it gets and when the last one came.
- The speed and the time left no longer count pauses of more than 2 minutes.
- A work that waits for its hours of the day now says so, and when it goes on.
- A finding inside a large AI work says whether it waits, is being worked on or is on hold, and whether somebody has to act. Whoever reads the finding sees it.
- Such a finding does not offer to ask AI again: it leads to the work.
- On the page of an AI work, what can be pressed stands under the header in words, ending waits behind "More actions", and hours are shown with the name of their time zone.
- An AI run of this server that was left behind by a stopped process now ends at its deadline.
- API: `GET /findings/ai-checks/{id}` adds `counts.asking`, `counts.in_line`, `per_minute`, `last_answer_at`, `hours_open_at` and `now`; `GET /findings/{id}/ai-check` adds `state`, `reason` and `check_id`; `GET /findings/{id}/ai-triage` carries that answer as `in_work`.
- Docs: server/docs/specs/ai-check-findings.md
