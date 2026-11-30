### Security: changing a security-pool member's end date needs a recent sign-in
- Moving or clearing the end date of a member of the approval policy's security pool team (`PATCH /api/v1/groups/{groupId}/members/{userId}`) now asks for the same recent re-authentication as adding or removing that member. A stale session can no longer keep a pool signer's access past its planned end. Other teams are unchanged.
- Docs: server/docs/architecture/authorization-matrix.md
