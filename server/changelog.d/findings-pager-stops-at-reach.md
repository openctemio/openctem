### Fixed: the findings pager no longer offers pages the server refuses

- A list with more than 10,000 rows showed "Page 1 of 543"; Last page (or any page past row 10,000) failed with "This link has a filter we do not know: page". The pager now stops at the last page the server answers, says "10,000+" and keeps Last page off; a page that is still too deep says so and offers Go to page 1.
- Tests: a contract test that every list on the shared filter contract takes the paging params and states the same limit as the web, and an e2e check that opens page 2 and the last page of every list with the shared table.
- Docs: none (the 10,000-row paging limit is already in the list query contract)
