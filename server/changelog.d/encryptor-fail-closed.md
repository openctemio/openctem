### Changed: secrets are refused when no encryption key is wired

- Integration credentials, organizations' AI keys and finding evidence secrets are refused, never stored in clear, if a service is ever built without an encryption key. Configured installations are unaffected: the server does not start without an encryption key.
- Docs: none (internal safeguard)
