### Security: one finder for secrets in text

- Tickets, notifications, AI prompts and the support bundle use one finder with one list of samples.
- A `Cookie:` or `Set-Cookie:` header is read anywhere in a line. The cookie names and the attributes stay readable, only the values are masked.
- A quoted password is masked up to its closing quote, spaces included, also in a JSON text inside another.
- Characters a reader does not see do not change what is found, and stay in the text around a masked value.
- Docs: server/docs/architecture/github-issue-ticketing.md
