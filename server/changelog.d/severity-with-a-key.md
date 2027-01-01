### Fixed: raising a severity with an API key or an AI application

- Raising the severity of a finding with an API key, or through a connected AI
  application after the person confirmed it, was not saved. The application
  answered only that the change may have been made. It is now saved, as it is for
  a person on the findings page. The earlier attempts changed nothing.
- Docs: server/docs/architecture/finding-severity-override.md
