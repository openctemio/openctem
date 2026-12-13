### Fixed: the console offers only actions that can work, and a refusal says why once

- Members: the organization settings answer gains `security.has_verified_domain`; with no verified email domain, Add user is disabled with the reason ("Invite them instead") instead of failing after the form.
- Ownership invitations: an invitation to an organization that has an owner by now is no longer listed, and accepting it answers 409 `OWNER_INVITATION_ORGANIZATION_OWNED` ("no longer valid: the organization already has an owner") instead of a bare 404; the console says it in one sentence. Every acceptance check stays (only the invited account reaches it, recent sign-in, no membership granted).
- Scans: after a scan is submitted for approval the page reloads it, so Run now is disabled with "Waiting for approval" at once; a refused start whose code has its own sentence shows that sentence once, not the same thing twice.
- Quick scan: an unavailable scanner says it cannot run now, never "the scan is saved".
- Findings: a person in no team is offered no Add finding and no Triage; triage Undo no longer counts a decision the lifecycle cannot walk back.
- Docs: none (console behaviour of existing pages; the new response field and error code are documented in the generated API reference)
