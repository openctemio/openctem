### Changed: who sees leaked accounts, and how a leaked password is shown

- **Behaviour change:** the built-in Member and Viewer roles no longer hold `findings:credentials:read`. Owners and administrators keep it; roles an organization made itself are not changed. To give the access back, make a role with "See leaked accounts" and add the people to it. API keys of people who lose the permission lose it too.
- **Behaviour change:** the same kind of exposure also holds keys and passwords that detection rules find on the organization's own web pages, and secrets found in code. Without "See leaked accounts" these rows are missing from the exposure register too. A missing row does not mean that it was fixed: ask someone who holds the permission. Secrets found in code are still listed as findings.
- **Security:** the exposure register (`/exposures`, `/attack-surface/exposures`) follows the permissions of leaked accounts: without `findings:credentials:read` they are left out of lists, counts and searches and answer 404 by id; adding, changing or deleting one there also needs `findings:credentials:write`.
- **Security:** messages about a new exposure, the audit entries of the register and the attack surface change feed no longer name the leaked account.
- **Security:** a leaked password shown with the eye hides after 30 seconds and when the window or tab is left; only one is shown at a time, and it is not kept in the request cache. One person can show 20 in 10 minutes; after that the answer is 429 and the administrators get a message.
- `POST /credentials/{id}/reveal` also shows one encrypted extra field: `{"field": "..."}`, a name from the new `hidden_fields`.
- The three permissions have plain names and a line that says what each opens: "See leaked accounts", "Handle leaked accounts", "Show leaked passwords".
- Docs: server/docs/architecture/credential-leaks.md, server/docs/api/credential-import.md, server/docs/architecture/authorization-matrix.md
