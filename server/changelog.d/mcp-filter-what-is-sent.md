### Changed: AI applications filter findings only by what they are sent

- An AI application that gets no details of findings filters, searches and sorts them only by what it is sent; `file_path` and
  `description` are refused, and the answer says who can allow details. The same holds for a saved view that uses one of them.
- Once details are allowed, it can filter by file. For a host it uses the filter by asset.
- Docs: server/docs/specs/mcp-finding-details.md
