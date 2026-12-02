### Fixed: list pagers offer only pages the server answers, and a page past the end opens the last page

- Every server-paged list (the shared table) pages through the first 10,000 rows only, the depth the server answers. Past that the footer keeps the real total, shows "Page N" without a page count, and Last page says why: narrow the list to reach the rest. Before, the vulnerabilities list offered page 401 and then failed with "1 filter error".
- A page past the last one (an old link, a list that shrank, a page typed in the address) opens the last page that has rows, instead of "Showing 976 to 750 of 750" over an empty list that says there is nothing.
- The vulnerabilities and emerging-threats strips show "—" with the reason when the list cannot be read, instead of zeros.
- Docs: none (paging behaviour of every list; the user guide does not describe page limits)
