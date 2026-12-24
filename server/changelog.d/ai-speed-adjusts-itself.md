### Changed: AI connections find their own speed

- When "Requests at the same time" is empty, a connection tries more while work waits, up to 16, and keeps what brings more answers in the same time. After late answers it uses fewer and tries again 10 minutes later; when that fails too, it waits longer each time, up to 2 hours.
- At a server of your own, the default of 20 requests a minute for each organization no longer holds back the triage queue. The organizations still take turns.
- A number you entered, or set with `AI_RATE_LIMIT_RPM` or `AI_RATE_LIMIT_TENANT_RPM`, stays a hard limit.
- Docs: server/docs/architecture/ai-triage.md (Capacity)
