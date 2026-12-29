### Fixed: the policy for outside AI applications saves, and holds for connections that already exist

- Saving the policy with a narrowed list of what applications may do no longer fails with "unknown scope".
- A permission the policy removes now counts for nothing on existing connections, including "do not ask me first": an application that could work without asking only through it asks again from its next request, and stops asking when it is allowed again. A person's own "ask before each comment" choice is unchanged.
- Docs: none (fix of unreleased behaviour)
