### Fixed: a list page past the last one opens the last page, and the phone pager shows "Page N" when the count is capped

- A page past the last one (an old link, a list that shrank, a page typed in the address) opens the last page that has rows, instead of "Showing 976 to 750 of 750" over an empty list that says there is nothing. For a list with more rows than a pager can reach, that is the deepest page the server answers.
- On a phone, the pager of a list whose count is capped shows "Page N" without a page count, as the desktop footer does.
- The vulnerabilities and emerging-threats strips show "—" with the reason when the list cannot be read, instead of zeros.
- Docs: none (paging behaviour of every list; the user guide does not describe page limits)
