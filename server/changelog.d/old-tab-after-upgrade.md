### Fixed: a tab left open during an upgrade recovers by itself

- Signing in from a browser tab that was open during an upgrade ended on an error page. The tab now reloads once, keeps the email address and says that OpenCTEM was updated. The password is never kept.
- On other pages the tab reloads once when nothing was typed. With unsaved input it never reloads by itself: the text stays and a notice offers Reload.
- Parts of a page that load on demand, such as the command menu or a dialog, never take the page with them when their file cannot be loaded.
- Tabs left open during an upgrade keep working or say what to do.
- Signing out of the app or the console clears this browser's session also when the API cannot confirm it; the sign-in page then says so. When the sign-out cannot reach the server, the page says "You are still signed in" and offers "Try again".
- `POST /api/v1/auth/logout` and `POST /api/v1/admin/auth/logout` answer 503 when the session could not be ended.
- The change works from the next upgrade on: a tab that still runs an older version is not helped by it.
- Docs: server/docs/specs/old-tab-after-upgrade.md, web/docs/security-architecture.md
