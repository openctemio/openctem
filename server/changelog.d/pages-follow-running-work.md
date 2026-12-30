### Fixed: pages follow running work to its end, and an AI notice opens its work

- A page opened on running work kept its first picture when the first read was slow, failed, or found
  no work yet: the AI check, a dashboard whose figures are being built, a scan run, a finding an AI
  check is to ask about, a source being retired, a retest, and the AI questions. They now read again
  until the work has ended, and notice work that begins later. A hidden browser tab does not ask, and
  finished work is not asked about again.
- The notices of an AI check (`ai_check`) carry a link to that check. They had none, so choosing one
  led nowhere. Notices sent before this version stay without a link.
- Docs: server/docs/specs/ai-check-findings.md
