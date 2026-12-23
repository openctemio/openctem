### Fixed: the API reference page opens in the browser again

- The API reference page (`/docs` and `/api/v1/admin/docs`) was sent with the content type `text/page`, which is not a type. With the `X-Content-Type-Options: nosniff` header every response carries, a browser does not render it as a page. It is `text/html; charset=utf-8` now. The page was wrong in every release since v0.10.0, where a rename of the page variable changed the header text too. The OpenAPI file itself was not affected, and no other header in the server had the same slip.
- The grouped view of findings (`group_by` severity, source, type and family) picks its column from a fixed list in code. The statements and the results are the same as before.
- Docs: none (the page and the query behave as the API reference already describes)
