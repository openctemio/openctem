### Added: AI connections through a gateway

- New provider kind "Anthropic-compatible server" beside "OpenAI-compatible server", for an organization's own AI and in the console: a gateway or model server that speaks the Anthropic Messages format, at your own address.
- Under Advanced: where the key goes (bearer, another header, or no key), requests a minute, and the time for an answer (10 seconds to 10 minutes) for slow models. The console also has a share for each organization and a certificate authority for this connection only.
- A connection that does not work now says why: key refused, not allowed, no credit, wrong address, a web page answered, certificate not trusted, model not there. `Retry-After` is followed.
- A server that refuses the JSON option is asked without it, and tokens it does not report are estimated for the monthly limit.
- A changed address, provider kind or sign-in needs the API key again. Another model at your own address ends the choice to send it real data and the mark as internal model. Existing connections keep working as they are.
- Docs: server/docs/architecture/ai-triage.md (Providers, Capacity), server/docs/specs/ai-api-standards.md
