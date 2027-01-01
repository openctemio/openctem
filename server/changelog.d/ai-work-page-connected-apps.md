### Fixed: the AI work page no longer says AI is not set up to a person whose AI app is connected

- The AI work page looked only at the built-in AI. A person who connected an AI application (for example a coding
  assistant) and has nothing given to the built-in AI now sees that the application is connected and when it was
  last used, with a link to their connected applications. Nothing is said while the connections are read, and "not
  set up" is not claimed when they cannot be read. The work an application does on findings is not listed on this
  page yet.
- Docs: server/docs/architecture/console-api-screens.md
