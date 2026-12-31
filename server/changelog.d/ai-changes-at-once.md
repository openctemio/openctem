### Changed: AI applications make changes at once by default

- A connected AI application now makes the changes its person may make at once:
  comments, requests, assigning, reported fixes, statuses, severities, tasks,
  pentest drafts and results, assets, scans, changing many at once and sending
  data out. The person opens no page and presses nothing.
- This also holds for applications connected before this release, unless their
  person had switched asking on.
- To be asked again: an administrator chooses "Ask before every change" or "Read
  only", or sets one kind of work to "Ask" or "Never", under Settings, AI, "When
  AI has to ask". A person ticks "Ask me before each change" when they connect an
  application, or switches "Ask before each change" on under My connected AI apps.
  A choice an organization stored before keeps its meaning.
- Deleting for good and widening what is scanned still ask. Approving, secrets
  and administration are still not possible. Rights, data scope, lifecycle
  rules, the limits of 100 changes an hour and 500 a day, audit and history are
  as before.
- A migration adds one column, `mcp_oauth_requests.ask_first`.
- Docs: server/docs/specs/ai-acts.md
