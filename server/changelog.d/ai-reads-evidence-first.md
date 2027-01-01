### Behaviour change: AI reads a finding's evidence before it calls it a false positive

- A connected AI application that asks for `false_positive` without having read the finding's evidence on that connection now gets `evidence_first`, with the call to make next. Nothing asks a person for anything more, and people and the REST API are not affected.
- The request shows the person who decides whether the evidence was read, none is stored, the application may not see it, or this is not known.
- Migrations `20270101171431` and `20270101171601` add one nullable column to finding approval requests. No backfill; the API need not stop.
- **Upgrade note:** no action. A skill or script that asks for a false positive straight after listing findings is told to read the evidence first.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
