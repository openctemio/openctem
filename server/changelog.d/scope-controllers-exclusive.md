### Fixed: domain re-check and program controllers run on one replica at a time

- The domain re-check sweep and the bug bounty program sync, assignment and feed controllers now take the controller lease, so with several API replicas each tick runs once: no duplicate proof-loss alerts, source fetches or program link rewrites.
- Docs: none (operational fix; no setting, request or API change)
