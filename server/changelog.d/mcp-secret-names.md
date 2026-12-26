### Security: AI applications never read a value whose field is named as a secret

- In an answer to an AI application, the value of a field such as `password`, `db_password` or `api_key` in imported metadata, and the `value` beside such a `name`, is masked by the name, whatever the value looks like.

Docs: server/docs/architecture/mcp-server.md
