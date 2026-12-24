### Fixed: an invitation says whether the mail server took the email

- After an invitation, and after "Resend email", the page shows whether the email was handed over to the mail server, refused, or not sent because no mail server is set up. A refusal has a plain reason. When the email did not leave, the page points to the invitation link. Without a record it says that the result is not known.
- `GET /api/v1/tenants/{tenant}/invitations/{invitationId}/email` returns the state and, after a refusal, one of five reasons. It never returns the mail server's text or address.
- Migration `20261224130000`: a nullable column `email_accepted_at` on `tenant_invitations`. No row is changed.
- A new invitation link removes the unsent email that carried the old link.
- Docs: server/docs/architecture/durable-jobs.md, server/docs/specs/invitation-mail-result.md
