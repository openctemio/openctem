### Fixed: "Ready to close" lists the findings of repositories

- Proposed closings of repository findings were not listed until now. They were recorded, but nobody could see, confirm or refuse them, so the findings stayed open. This concerns organizations that review closings, and a CI run in which more than 100 findings and over half of a tool's vanish.
- Only findings of the default branch are offered. One that lives only on a side branch, or that a protected branch still has open, is not. While a repository has several branches marked as default, none of its findings is offered.
- Upgrade: earlier proposals appear in the list at once when they are still true. The others are withdrawn with the reason: closed since, seen again since, or not of the default branch any more. No finding changes. The API does not have to stop.
- **Upgrade note:** Earlier proposals to close repository findings appear in "Ready to close" at once, so the list can be longer that day. Outdated ones are withdrawn. No finding changes.
- Docs: server/docs/architecture/finding-verification-plan.md (Ready to close)
