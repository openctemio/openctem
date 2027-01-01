### Security: a saved proxy that cannot be used is never replaced by a direct connection

- When the saved outbound connections cannot be used (the proxy passwords do not decrypt, the value does not validate, or it has not been read since start), the connections it covers are held instead of using the server's environment.
- Held notifications wait without using a try. The outbound connections page and System status say what is on hold, and the platform administrators are told once.
- Before upgrading: if your saved proxy password already cannot be read (usually after `APP_ENCRYPTION_KEY` changed), those connections go out another way today and stop after the upgrade. `server doctor` warns about it: enter the password again before or right after the upgrade.
- Going back to an earlier version restores the old behaviour: it connects without the saved proxy.
- Docs: server/docs/architecture/outbound-requests.md
