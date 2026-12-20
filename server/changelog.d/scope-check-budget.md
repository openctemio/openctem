### Security: the scope check has a rate limit and answers members who cannot scan with the scope decision only

- `POST /scope/check` is limited per member (30 a minute) and per organization (120 a minute), counted in the store every API replica shares. Over the limit it answers 429.
- A member who may read scope but cannot create or start scans gets the scope decision only: no scan-zone routing runs for them, so no name is looked up on their behalf and the answer does not depend on whether a name resolves.
- The "why" of a refused target now reads every scope entry of the organization, not only the first page, so a pending, expired or deactivated entry is named however many entries there are.
- Docs: server/docs/architecture/active-probe-gate.md
