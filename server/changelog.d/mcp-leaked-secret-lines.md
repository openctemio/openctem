### Added: an AI application can judge a leaked secret without getting it

- With details of findings allowed, `get_finding` now gives an application over MCP the rule, the file and line, the lines around a leaked secret with its value hidden, and whether it is still in the files or only in the history. Before, it got the file and line only.
- Lines leave only when a mask stands where the secret was reported. Otherwise they stay inside and the answer says why, and whether a new scan may bring them.
- Descriptions and comments about a leaked key or token come with every word hidden that could be its value. Those about a password stay inside.
- An existing permission covers it; the texts of the switch and of the permission page say so. To stop it, turn off "Allow details and evidence" in Settings, Outside AI apps (MCP), Policy.
- Titles, paths and addresses of leaked secrets hide a part that may be the value, in every tool and prompt. So do the names of fix tasks.
- Remediation groups of one secret no longer show an internal key.
- The whole value is hidden, also when a scanner masks only a part of it.
- Docs: server/docs/architecture/mcp-server.md
