### Fixed: messages to a Teams Workflows webhook are no longer reported as failed

- A Teams webhook made with Workflows answers "202 Accepted". The platform read this as a failure, showed the channel test as failed and could send the same message again. Any 2xx answer now counts as delivered.
- Docs: none (the setup steps do not change)
