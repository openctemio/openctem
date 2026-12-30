### Fixed: a web error report says where the error was thrown

- The report the web console sends when it hits an error now also names the
  console's own script file, with line and column, or says "outside" when the
  error came from something else in the browser, such as an extension. The API
  writes it to the log line `web client error reported` as `place`, after
  checking its shape. As before, no message, stack, address or user detail is
  sent, and nothing is named of a script that is not the console's.
- Docs: `server/docs/operations/monitoring.md`.
