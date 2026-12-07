### Fixed: settings pages no longer crash on an empty or unfamiliar value

- API keys and the keys of a service account: a key with no scopes in the database (the column allows null) is read as a key with an empty scope list, so the page shows the list instead of "This page could not be shown".
- Scanner templates: a template with no status, or a status this build does not know, shows an "Unknown" chip with a neutral icon instead of crashing the page; an unknown source shows its own name.
- Docs: none (a page that failed to show now shows, no documented behaviour changes)
