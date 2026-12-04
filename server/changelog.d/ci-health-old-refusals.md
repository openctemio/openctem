### Fixed: CI Health no longer lists old refused jobs as still refused when the rules already admit them

- Refused jobs recorded before the exchange kept the configurations and issuer that judged them are now judged again by the provider's enabled configurations of that issuer (the only issuer of the provider when the record has none). Before, they always read "unknown" and stayed under "Still refused" with a fix button for a pattern that was already in the rules, such as "Allow feature/*".
- Old records are now also reported as still refused when the rule that refuses them reads only what the record kept (branch and tag, owner, repository, event); a rule on a value they never kept (whether the branch is protected) still reads unknown. Display only: nothing is admitted or re-run.
- Health and the refused-jobs sheet show "Still refused" for the last 7 days only (the same window as the headline); older ones fold under "Older", and rule refusals that cannot be judged again under "Cannot be checked again".
- A fix button never offers an entry the configuration already holds or already matches; such an old record reads "The current rules allow this now".
- The Branches and tags help states the edge cases: names are case-sensitive, `develop*` admits `develop` and `developabc` but not `develop/x`, `feature/*` stops at a slash, a short `v*` also admits a branch named `v1` (use `refs/tags/v*` for tags only), merge request pipelines including merged results and merge trains match `merge-requests/*`.
- Docs: server/docs/architecture/ci-runner-identity.md
