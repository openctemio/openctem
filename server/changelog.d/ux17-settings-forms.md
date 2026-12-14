### Fixed: settings forms mark every invalid field at once, in the reader's language

- Settings, General: an organization name that is too short, a web address that is not one and an invalid name in the web address are all marked on the first press of Save, each with its own sentence in English and Vietnamese, and nothing is sent. Before, only the name was marked, with the server's English "must be at least 2 characters", and the web site was not marked at all.
- Every form that shows the API's validation sentences ("is required", "must be at least 2 characters", "must be one of: ...") now shows them in the reader's language; English is unchanged.
- Scanning, Proxies, New pool: a missing name and a missing proxy list are marked together on the first press and the name gets the focus. Before, each press reported one field, the lower one first.
- Docs: none (defect fixes; no documented behaviour changes)
