### Changed: putting an exclusion into effect asks about critical findings

- Approving a "Not ours" or "Retired" exclusion, or putting back one that was lifted, now shows how many open critical, P0 or known exploited findings it would close, and asks for a confirmation, as adding one does. Undo asks too.
- When an organization leaves Strict, waiting exclusions that would close such findings stay waiting until a person confirms them, and say so. The others take effect as before. The settings page shows how many stay, and the people who can confirm them get one notice.
- Upgrade note for scripts: `POST /scope/exclusions/{id}/activate` and `POST /scope/exclusions/{id}/approve` can answer 409 `EXCLUSION_CLOSES_CRITICAL_FINDINGS` with `critical_findings`. Send `{"confirm_critical": true}` to go on. A request without a body still works when nothing critical would close.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/specs/out-of-scope-put-in-effect.md
