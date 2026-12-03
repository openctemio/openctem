### Fixed: avatars show a person's real initials everywhere

- Pentest campaigns list: the Team column drew "U" for every person whose name is longer than ten letters. It now shows each person's initials (the shared avatars), the rest as "+N", and every name on hover.
- Campaign team, people pickers, role and group members, finding evidence and remediation steps, activity, the account page and the user menu use one initials rule: the first letters of the first and last word ("Nguyễn Văn An" is "NA", not "NVA"), whole letters for accented names, the e-mail when there is no name.
- A test fails on a new hand-made initials helper or a first-letter avatar.
- Docs: none (avatar text only; no behaviour or API change)
