### Fixed: the PDF report prints Arabic, names emoji, and a report that stopped generating reads Failed

- Report PDF: Arabic text (a finding title, a person's name, a description) prints as written, with joined letters and in right-to-left order, instead of a row of replacement marks. Hebrew and Arabic lines are ordered line by line after wrapping. No font was added: the embedded DejaVu Sans already draws Arabic in regular and bold, and an italic piece falls back to regular.
- Report PDF: an emoji or symbol the font cannot draw is written as its name in square brackets ("[rocket]", "[flag VN]") instead of a mark.
- Report PDF: letters of a script the font lacks (Han or Thai, for example) still print as a mark, and the report now ends with a note that names those scripts and points to the HTML and JSON versions for the exact text.
- Report PDF: direction marks and overrides in finding text are not printed and cannot reorder the report's text.
- Reports list: a report left "Generating" by a request that ended without finishing it is shown as Failed with the reason after 15 minutes; a failed report offers Generate again (same type, format and options; the failed attempt is removed once the new report exists) and Delete.
- Docs: server/docs/architecture/report-pdf-export.md
