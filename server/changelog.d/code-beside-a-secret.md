### Fixed: code beside a leaked secret is masked

- Code beside a leaked secret is masked as strictly as the secret itself: in the console and the API, in tickets, in what the platform's AI reads and in what connected applications read. In a file a secret scanner reported, and in the own file of a hard-coded credential finding, every line of code keeps only what stands clear of a hidden value, or reads `[line hidden]`. The same holds for the labels and messages of data flow steps and for the command and extracted values of evidence.
- A leaked-secret finding still shows its own stored lines, with the value hidden, and hides the lines of the other secrets reported in that file.
- When the check for leaked secrets cannot run, the code is left out. `get_finding` says `code_not_checked`.
- Migration `20261231101000_finding_secret_places_index` adds an index on secret findings. It is built without blocking writes.
- Docs: none (masking of existing views; no setting, request or page changes)
