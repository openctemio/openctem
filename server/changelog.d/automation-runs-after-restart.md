### Fixed: automation runs survive a server restart

- A run that was waiting or between steps when the server stopped now goes on from its last finished step.
- A run whose action or notification step was under way fails and says the step may or may not have taken effect. It is not repeated.
- A run interrupted twice, or never started within 24 hours, fails with the reason. Interrupted runs are handled within about 10 minutes instead of after an hour.

Docs: server/docs/architecture/automations.md
