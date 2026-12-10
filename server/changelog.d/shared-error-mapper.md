### Fixed: one mapping from service errors to API responses

- Handlers now turn a service error into a response through one shared mapper, so the same kind of error gets the same status everywhere: not found 404, a duplicate or conflicting change 409, invalid input 400, a refusal 403, a query that took too long 503. About 50 handler mappers that answered 500 for some of these now answer the right status; for example creating a custom tool with the name of a platform tool answers 409 instead of 500, and a refused tool change gives its real reason instead of one fixed sentence about built-in tools.
- A group slug that is already taken answers 409, like every other duplicate name (it answered 400).
- Errors written by middleware (an unregistered account, an unsupported or unreadable compressed body, a recovered failure) and a missing API description now use the JSON error shape instead of plain text.
- Every other 5xx keeps a generic message; the error text stays in the server log with the request id.
- Docs: server/docs/architecture/error-responses.md
