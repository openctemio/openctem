### Fixed: an AI application no longer says that you lack a right you have

- What a connection may not do was told as a right the person lacks, so people were sent to an administrator for nothing. Every answer now says which it is: the person lacks the right, only this connection does not carry it, the organization keeps it from AI, or no AI application may use it.
- `list_finding_transitions` answers `connection_lacks_right`, `organization_limits_ai` or `only_on_the_page` instead of `missing_permission` in those cases, with a link to the finding.
- `my_work` names requests that wait for your decision when the connection may not read them.
- With an API key the answer says that it does not know what the person may do.
- Docs: server/docs/architecture/mcp-server.md
