### Fixed: a record that is not there leads back to its list, and empty lists say why they are empty

- A pentest campaign or a remediation task that cannot be found (deleted, an old link, or outside what the person can see) now offers "All campaigns" / "Back to tasks" instead of a dead end, and the sentence says it may be outside what you can see. The campaign page no longer adds a "Not found" error toast on top of that state.
- Pentest campaigns: a person who cannot create campaigns and is on none reads "You are not on any campaign yet" with "Ask a campaign lead to add you", not "Create your first pentest campaign". The campaign picker of a new pentest finding says the same when no campaign the person is on is open.
- Remediation campaigns: a person who cannot create one is told the list shows the campaigns in the data they can see and who to ask, not "Create a campaign".
- Threat model: a model with no threats and no filter set says "No threats in this model yet" and how they appear, instead of "No threats match these filters".
- Assets: while the list fails to load (for example under a rate limit) the header no longer counts "0 assets"; it says the total could not be counted.
- Access rules are unchanged: the same records are refused as before, only the words and the way back changed.
- Docs: none (wording of empty, not-found and failed states; no behaviour to document)
