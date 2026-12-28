### Changed: the history says who gave an AI agent its work, under the names of that time

- What a built-in AI agent did for a person reads "Le Ha, via Pentest". What nobody asked for reads
  "Pentest, ran by itself"; a press tells who is responsible for the agent. The request waiting on a
  finding says it the same way.
- The person who gave an AI agent its work no longer approves what it requests: a status, a severity
  or a group. Another approver decides. An organization's only member approves it as they approve
  their own request.
- An entry shows the name its author had when it was written. Renames made before this version were
  not recorded. Erasing an account removes the former names with it.
- An application that carries the name of a member or an AI agent of the organization cannot be
  connected there.
- API: `via.automatic`; the refusal code `APPROVAL_BY_GIVER` (403).
- Docs: server/docs/architecture/via-label.md, server/docs/specs/via-person-and-names.md
