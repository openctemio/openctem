### Fixed: an added repository is found by its id or its full path

- A repository that is added is the stored one only by its id or its full path at the same code host. Two repositories of the same short name are two assets.
- Repositories added from now on are named by host and path (`github.com/acme/shop`), as CI and repository import name them. Existing ones keep their names. The inventory shows the path first and the host after it.
- Adding a repository that is stored already keeps its name, id, path and address.
- A repository that was deleted and made again at the code host under the same path stays one asset; its history says that the id at the host changed.
- Several requests that add the same new repository at once share one asset. When a later step of an add fails, the stored repository stays and adding it again completes it.
- The sync dialog marks a repository as imported by its id or full path, for every repository and not only the first 100 (`imported` in `GET /integrations/{id}/repositories`).
- **Upgrade note:** an API client that looks for a repository it added by its short name finds it by `full_name` or by the id in the answer. Nothing stored is changed by the upgrade.
- Docs: server/docs/architecture/ci-runner-identity.md
