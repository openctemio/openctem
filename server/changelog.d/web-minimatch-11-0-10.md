### Security: the web build uses minimatch 11.0.10

- minimatch 11.0.5 had a high-severity advisory (quadratic compile time for long wildcard patterns, CVE-2026-140008). The web lockfile now resolves 11.0.10, and the override floor for the TypeScript ESLint parser is 11.0.7. Only build and lint tooling uses it.
- Docs: none (dependency update; no behaviour, request or API change)
