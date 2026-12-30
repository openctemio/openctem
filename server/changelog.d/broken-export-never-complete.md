### Fixed: a broken export never looks complete

- In every version so far: a findings export that broke off midway ended like a whole one, so the browser saved a part of the findings as the full file. It now breaks the connection: the browser reports the failure and saves nothing, and an API client gets a transfer error (curl exits with an error). The audit log export and the export of an AI check do the same.
- In every version so far: the figures the API sends after the last row of a findings export (`X-Export-Rows`, `X-Export-Truncated`) and of an AI check export never arrived. They do now.
- In every version so far: Test campaigns. A findings export with more than 10,000 findings left out the rest and said nothing. The page now says so before the download, and so does the file name. The API answers `X-Export-Max-Rows` and `X-Export-Truncated`. A refused export shows the reason instead of saving it as a file.
- Docs: server/docs/architecture/list-query-contract.md
