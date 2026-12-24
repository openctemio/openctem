### Added: a private certificate authority for an organization's AI connection

- Settings > AI > Own provider > Advanced takes the certificate of the authority that issued the server's certificate, like the console does. It is trusted for that connection only; the name and the dates are still checked, and private addresses stay the platform's decision.
- Both pages show the name of each saved authority and the day it expires. A private key pasted by mistake is refused with a sentence that says so. Up to 20 certificates and 64 KB; the console no longer refuses a bundle above 8 KB as an invalid request.
- Another authority needs the API key and the extra headers again, and ends the choice to send real data.
- Database: a new column `ca_pem` in `tenant_ai_settings`; no stored value changes.
- Docs: server/docs/architecture/ai-triage.md (Providers), server/docs/specs/ai-api-standards-3.md
