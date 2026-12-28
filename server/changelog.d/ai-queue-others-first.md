### Fixed: one finding the AI model fails on no longer holds up the other requests of the same person

- When the provider answers the request for one finding with a server error or as overloaded each time, that request is tried again behind the others, a little later each time. Before, it was taken first again, and the other findings the same person had selected, or the automatic triage of the organization, waited.
- Docs: server/docs/architecture/ai-triage.md
