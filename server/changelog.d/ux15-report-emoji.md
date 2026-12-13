### Fixed: a campaign report renders when finding text holds characters outside the report font

- Generate report (PDF) no longer fails with a server error when a finding, the campaign or a team member's name holds a character the report font cannot draw (an emoji, for example): the character is printed as a replacement mark and the report is generated.
- If the PDF writer still stops, the report ends as failed with a plain reason that names the finding it stopped on, instead of staying "generating"; any other renderer failure also ends the report as failed.
- Completing a campaign counts only completed reports as generated: a failed or unfinished report no longer shows in "Reports: N generated".
- Docs: none (a defect fix; report generation works as documented)
