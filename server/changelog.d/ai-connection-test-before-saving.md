### Changed: the console tests an AI connection before it is saved

- System > AI provider tests the values on the page; nothing is stored. The saved key and extra headers go only to the destination they were entered for, so another address, format, sign-in, authority or private-network switch needs them again. It also says when the server does not take the JSON option or does not report tokens.
- A test needs the confirmation of protected actions, once for the tests that follow. Each administrator has 3 tests at once, then one every 5 seconds. Every test is audited (`platform.ai_provider_tested`) without a key, a header's value or a certificate; the audit row of an organization's test has its address too.
- API: `POST /api/v1/admin/settings/ai/test` takes the fields of the settings, or no body for the saved ones, and answers 200 with `json_refused` and `usage_missing` instead of 204.
- Docs: server/docs/architecture/ai-triage.md (Providers), server/docs/specs/ai-api-standards-3.md
