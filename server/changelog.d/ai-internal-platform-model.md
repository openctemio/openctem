### Added: the platform's own AI model can be marked as internal

- A platform administrator can mark an OpenAI-compatible server set in the console as internal and name who runs it: `PUT` and `DELETE /admin/settings/ai/internal` (super admin, a fresh confirmation and a reason; audited as critical and sent to every administrator). A named hosted provider can never be marked.
- Nothing is sent because of the mark. Each organization that uses the platform's model can then turn on real data, and as a second step secret values, in Settings > AI, as for its own model. Until it does, it sends masked data as before. Organizations see who runs the model, never its address.
- Another address or provider, or removing the mark, turns this off for every organization at once, and marking again does not turn it back on.
- No migration; nothing changes until a model is marked.
- Docs: server/docs/architecture/ai-context-masking.md, server/docs/specs/ai-internal-platform-model.md
