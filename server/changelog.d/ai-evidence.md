### Added: an AI model can read what the scanner recorded

- Settings can let the AI model in use read the request and answer, the output of the tool and the package versions of a finding, so that it can tell a real finding from a false positive. It is off until an owner or administrator turns it on, after a recent sign-in, for one connection. Another provider, address, model or sign-in turns it off.
- Cookies, tokens, passwords and the bodies of a sign-in are removed first, for every model. What cannot be cleaned safely is left out, a long text keeps the part the check matched, and the prompt says what is missing. When it is not known which part that is, the answer cannot be "likely false positive".
- A leaked secret never sends any of it, and a text that gives the model orders is marked.
- The API is `POST` and `DELETE /api/v1/organization/settings/ai/masking/evidence`. No migration.
- Docs: server/docs/architecture/ai-context-masking.md
