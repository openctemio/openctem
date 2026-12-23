# Jira Priority comes from the priority class

- Status: Building
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

A mapping fills the Jira field Priority from the finding's severity. Severity says how bad the weakness is. OpenCTEM also has a priority class, P0 to P3, that says how soon to act: it takes exploitation, reachability and the value of the asset into account. Jira's Priority is the "how soon" field, so it should carry the priority class. Solved when a new mapping, and a ticket made without a mapping, fill Priority from the priority class, a saved mapping is left as saved, and a ticket is never filled with a value OpenCTEM invented because a finding has no class yet.

A ticket's fields are written when the ticket is created. Nothing here, and nothing in the product today, rewrites them later: a class that changes after the ticket exists does not reach Jira.

## Requirements

- **R1.** The suggestion for a Jira field named Priority (or "Ưu tiên", "Mức ưu tiên", "Độ ưu tiên") reads the priority class. A field named Severity (or "Mức độ", "Mức độ nghiêm trọng") keeps reading severity.
- **R2.** The presets Security bug and Service desk incident fill Priority from the priority class: P0 Highest, P1 High, P2 Medium, P3 Low. Their descriptions say "priority class as priority".
- **R3.** The value map is built from the project's real options by the words people use for the four levels: Highest, Blocker, Critical, Urgent (P0); High, Major (P1); Medium, Normal (P2); Low, Lowest, Minor (P3); and the Vietnamese names. Inside a class the word that comes first in that list wins, whatever order Jira lists the options in. An option named P0 to P3 is that class and wins over the word lists. A class without an option of its own takes the option of the next more urgent class (or the next less urgent one when none is above), so every class has a value. When several classes share one option the check gives a note; it never blocks.
- **R4.** A finding with no priority class yet is sent without the Priority field: the class rows carry no Otherwise value, and the tracker applies its own default. A project that requires Priority and has no default refuses the ticket; the error names the field, and the retry works once the finding has a class.
- **R5.** A saved mapping is never rewritten. The editor shows one plain line on a row that fills Priority from severity, with one button that switches the row to the priority class and rebuilds its map from the project's options. Delivered by a second pull request on the mapping editor, not by this one.
- **R6.** The changelog says new mappings differ and saved ones stay.
- **R7.** A ticket created without a field mapping (the built-in ticket) sends the priority class as Priority on the default table: P0 Highest, P1 High, P2 Medium, P3 Low. A finding without a class uses the severity table. An organization that edited its severity table or its default priority keeps those values as before; a stored table equal to the defaults counts as not edited. Existing tickets are not touched.

## Scenarios

1. Options Highest, High, Medium, Low, Lowest: Suggest gives P0 Highest, P1 High, P2 Medium, P3 Low.
2. Options Critical, Major, Minor: P0 Critical, P1 Major, P2 Major, P3 Minor, and the check notes that P1 and P2 share Major.
3. Options Highest and Lowest: P0, P1 and P2 Highest, P3 Lowest, with the same note.
4. The older Jira list Blocker, Critical, Major, Minor, Trivial: P0 Blocker, P1 Major, P2 Major, P3 Minor (Critical and Trivial stay unused, and the check notes that P1 and P2 share Major).
5. Options named P0 to P3, or "P1 Medium" and "P2 High": each is its own class by its name.
6. Vietnamese names (Rất cao, Cao, Trung bình, Thấp): all four matched.
7. A finding of class P1 creates a ticket with Priority High. A finding with no class creates it without Priority.
8. The built-in ticket of a finding with class P0 and severity high sends Highest; with an edited severity table it sends the table's value for high.
9. A saved severity mapping renders as before.

## Tests

R1, R3: `pkg/domain/ticketmap/priority_class_test.go` (`TestSuggest_PriorityFieldReadsThePriorityClass`, `TestSuggest_SeverityFieldKeepsSeverity`, `TestSuggest_VietnamesePriorityNames`, `TestSuggest_PriorityMapIsIndependentOfOptionOrder`, `TestValidate_NotesWhenSeveralClassesShareOneOption`). R2: `TestPresets_PriorityComesFromThePriorityClass`; a preset is a copy when applied: `TestPresets_AreIndependentCopies`. R4: `TestRender_PriorityFromTheClass_AndNoneWhenUnclassified` and `internal/app/jira/priority_class_test.go` (`TestCreateTicket_RequiredPriorityRefusalNamesTheFieldAndTheRetryWorks`). R7: `internal/app/jira/priority_class_test.go` (`TestPriorityForFinding_*`, `TestCreateTicket_BuiltInPriorityFollowsTheClass`). R5: the mapping editor pull request. R6: the changelog check.
