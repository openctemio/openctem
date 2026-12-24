### Fixed: Going back from a deep page no longer replaces the console with an error page

- On a window too narrow for the whole breadcrumb, leaving a deep page (such as a ticket mapping) for a page with fewer levels could replace the whole console with "Something went wrong". Back and links now always open the page.
- Error reports from the browser also say what caught the error (a section, the whole console, an uncaught error or a promise), so operators can find such a fault sooner. Still no message, stack or address.
- Docs: server/docs/operations/monitoring.md
