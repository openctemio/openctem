### Security: a scope check names a private program to its members only

- `POST /scope/check` and the `check_scope` tool of AI applications answer `no_entry` where only a private bug-bounty program the person is not in covers the target. Members and organization owners get the full answer, and so does everyone for a public program.
- **Upgrade note:** an administrator outside the program who checks such a target before a scan reads that nothing covers it. What a scan may do is unchanged.

Docs: server/docs/rfcs/RFC-065-bug-bounty-programs.md
