### Fixed: clearing the credentials of an integration leaves none stored

- Clearing the credentials stored an encrypted empty text, so the integration still counted as having credentials. For example, a Tenable connection that was switched to a sensor could not be edited afterwards.
- Docs: none (the behaviour the page describes)
