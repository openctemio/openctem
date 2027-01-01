### Behaviour change: continuous coverage now checks root domains for open ports and websites

- A root domain now gets the port scan (every 7 days) and the web probe (every 3 days) in continuous coverage, as a name under it already does. Until now a site served on the root domain itself could be missed.
- This is on by default. It runs only for a root domain that resolves, and every existing limit applies as before: exclusions, rejected or undecided assets, guardrails and the low-impact limits for unclassified assets.
- **Upgrade note:** expect up to one more target per root domain in these two kinds of scan.
- Docs: server/docs/architecture/asset-coverage.md
