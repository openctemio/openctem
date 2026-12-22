### Added: change the owner's email of an organization whose owner has not set a password

- The platform console's Users tab shows **Change email** on an owner who has never set a password or signed in. It replaces the wrong address (only if the new one has no account), stops every earlier set-password link and invitation for the old address, and sends or shows a new one-time link. Same permission, fresh step-up, reason and rate limit as New setup link. The audit log records both addresses masked, and the other platform administrators are told by email. New endpoint `POST /api/v1/admin/platform-users/{user_id}/owner-email`.
- Docs: server/docs/architecture/organization-ownership-invitations.md
