### Changed: a CI scan no longer opens a task for every secret it finds

- A scan that finds new secrets sends one notice with the count instead of opening one remediation task per secret. It goes to the repository's primary owner, or to the administrators when no owner can receive it. The findings are the same, and the CI gate blocks as before.
- The notice names the repository and the count. It does not name the secret, its type, file or line.
- Upgrade note: tasks opened earlier stay, and a new sighting of the same secret still joins an unfinished one. To get the new event on a channel that lists its event types, add "CI new secrets" to that channel.
- Docs: server/docs/rfcs/RFC-051-ci-runner-identity-and-gate.md, server/docs/architecture/notification-system.md, server/docs/architecture/remediation-tasks.md.
