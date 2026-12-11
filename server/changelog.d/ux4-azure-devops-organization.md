### Fixed: an Azure DevOps connection without its organization is refused when saved and answers 400 when synced

- Creating, editing or testing an Azure DevOps connection without the organization is refused with a plain sentence. A connection already stored without one answers "Add the Azure DevOps organization name in the connection's settings, then try again." (400) when its repositories are listed or read, instead of "An internal error occurred" (500).
- Docs: none (the organization was already described as required for Azure DevOps in the connection form help; no setting, route or wording of the docs changes)
