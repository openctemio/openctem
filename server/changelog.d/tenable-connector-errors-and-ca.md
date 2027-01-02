### Security: Fixed connector error texts, keys again after a CA change

- A failed Tenable.sc sync now shows a fixed code and sentence (for example `unreachable`, `certificate`, `keys_refused`) in place of the connector's own text. A failed scan keeps its text unless it describes the network. The detail is in the connector's log.
- Changing the CA certificate of a Tenable connection now asks for the API keys again, as changing its address does.
- Docs: server/docs/architecture/tenable-sc-connector.md
