### Security: changing a proxy pool asks you to confirm your identity again

- Creating or updating a proxy pool, turning the organization default on or off, replacing its endpoints or credentials, changing one endpoint, setting a sensor's network path and deleting a pool now ask the signed-in person to confirm their identity again (`403 STEP_UP_REQUIRED`, then the console's confirmation dialog). A stolen session can no longer send every scan through a proxy of its own.
- Always on, part of the security floor (the critical step-up tier): no organization setting turns it off. Reads, the Test button and the proxy test echo are unchanged. API keys cannot make these changes.
- Docs: server/docs/architecture/sensor-proxies.md (also server/docs/architecture/step-up-reauth.md and server/docs/architecture/authorization-matrix.md)
