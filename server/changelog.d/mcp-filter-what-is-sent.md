### Changed: AI applications filter findings only by what they are sent

- A connected AI application that gets no details of findings can no longer filter, search or sort them by file, address or
  description, and a search finds a title only by what is sent of it. The answer says who can allow details. A saved view that
  filters by one of these cannot be used by such an application.
- Once details are allowed, it can filter by file. For a host it uses the filter by asset.
- Docs: server/docs/specs/mcp-finding-details.md
