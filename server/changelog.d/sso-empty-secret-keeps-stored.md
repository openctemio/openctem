### Fixed: an empty client secret field no longer erases the stored secret
- In an organization without an owner yet, an update of an identity provider that sent an empty client secret replaced the stored one with nothing, and sign-in through it stopped. An empty field now keeps the stored secret.
- Docs: none (restores the described behaviour)
