### Changed: a session refresh is shared only within one browser

- The web server remembers a session refresh for a few seconds, so parallel requests of one browser do not refresh twice. It now keeps that answer for the browser that asked; any other client is checked by the server as usual.
- A signed-in browser without the cookie that identifies it gets it before the page opens, so several pages opened together keep the session. The page then loads one extra time, once.
- Docs: server/docs/architecture/session-refresh.md
