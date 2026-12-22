### Fixed: the Campaigns list looks like the other lists
- The name is one line with the shared name link and the cut-text tooltip (a plain click opens the campaign, a modified click follows the link). Type is its own column; Kind and Type use the shared classification tag. The cells take the table's text size.
- A window across two years shows both years, and an end before its start reads "(end before start)" with the years shown, instead of "Jul 14 to Jun 14".
- Behaviour change: a Fix campaign's due date before its start date is refused on create and on edit (validation error "due_date must not be before start_date"), as a Test campaign's end date is. A campaign stored with such dates stays readable and editable in its other fields; only a change of a date is checked.
- Lead: a Fix campaign's owner is shown by name, as a Test campaign's lead was (the list carried only the id). One query names the whole page, and only current members of your organization are named; an owner who left or belongs to another organization stays unnamed.
- Docs: none (a validation message of an existing field; no new request field)
