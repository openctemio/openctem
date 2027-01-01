### Fixed: `./openctem relay-command` works on a running installation

- The command started a second container of the API, which cannot get the API's fixed address while the API runs, so it ended with "Address already in use" and printed no block. It now runs inside the running API container.
- When the job signer's key cannot be read, the command now says so instead of ending without a message.
- Docs: none (the documented command is unchanged)
