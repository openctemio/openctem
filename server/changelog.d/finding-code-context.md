### Added: SAST findings show the code around them, and data flow steps explain themselves

- The finding detail shows the flagged lines with the lines around them, with real line numbers, whether the scanner sent the surrounding lines or only the flagged snippet. Long lines scroll inside the block; on a phone the block shows the flagged lines plus two either side, with Show more.
- Data flow: each step shows its full code line with the token marked and a one-line caption in plain words (source, propagation, sanitizer, sink and what the sink reaches, from the finding CWE). Steps close together in one file share one code block with a numbered marker per step.
- Works with or without the new data flow fields (context_snippet, context_start_line); older findings keep the single-line view.
- Docs: none (display of existing finding data; no setting, request or install change)
