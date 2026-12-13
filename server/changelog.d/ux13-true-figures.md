### Fixed: one record per number on findings, vulnerabilities, emerging threats and priority previews

- Vulnerabilities list and page: a CVE the vulnerability catalog has no row for, but the CVE corpus holds (the record the emerging threat page reads), is no longer "Not in the catalog yet"; the list title and the page description fall back to the corpus description. The exposure answer gains `intel.in_corpus` and `intel.corpus_description`.
- Emerging threats: an alert marked not affected answers `recommended_action: not_affected` instead of patch advice.
- Priority rule test run: the answer gains `changed` (matches whose class would really change); the sample lists only real changes, the headline counts them, and the evaluated total is the one figure shown.
- Findings: the EPSS score and rank shown together come from one record, and a rank under 1 next to a probability of 1% or more is shown as unknown, never "0th percentile".
- Docs: none (corrections of figures shown in the console; the new response fields are additive and documented in the generated API reference)
