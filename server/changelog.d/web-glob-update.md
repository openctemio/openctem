### Security: the web build uses a glob release without the known faults

- The web app's build tools use `glob` 15.0.20 (was 14.0.9), which fixes CVE-2026-162270 and CVE-2026-162268. The package is only used while the web app is built.

Docs: none (build dependency only, no behaviour change)
