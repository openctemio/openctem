### Fixed: a finding has one title in the list, the drawer and its page

- The findings list, the finding drawer, triage and the finding's page show the same title text, made by one helper. The drawer no longer rewrote "libc6: glibc ld.so …" to "Glibc ld.so … in libc6" (a re-cased product name the list and the page did not show).
- A leading "package: " is dropped only when the next word repeats it ("django: Django SQL injection" reads "Django SQL injection"); the words are never re-cased or reordered. Secret findings still read "<kind> in <file>" and a SAST finding titled by its rule slug reads its message, now in the list as well.
- Docs: none (display text only; no setting or behaviour to document)
