### Added: the AI gets the data flow of a code finding

- For a finding in code, the question to the AI holds the steps the scanner followed and the code around them, so it can read a function that is called beside the reported line but stands in another file. It applies to AI checks and to the analysis of one finding.
- It is restricted data and is sent only when the data class of AI triage allows code. It is masked like code, at most 4,500 bytes, and only of the commit the finding was last seen in.
- A data flow that a scan reports again without a change now names the commit of that scan. Data flows stored for an earlier commit are sent to the AI again after the next scan.
- Docs: server/docs/architecture/ai-triage.md
