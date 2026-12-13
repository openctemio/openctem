### Fixed: disabled actions say why, forms keep what was typed, and a one-time link asks before it is lost

- Console: the scan approval rule editor says what is missing beside a disabled Save rule and Try it on existing scans (for example "Give the rule a name first.").
- Console: Create a task from a query says "Write a query and preview it first." before the first preview; from selected vulnerabilities it names the picked CVEs in words, with the query folded behind "Show as a query".
- Console: Add user > Invite instead opens the invite form with the address already typed.
- Console: Add threat actor marks an empty name under the field and moves focus there instead of only a toast.
- Console: example placeholders in the scan profile and credential forms start with "e.g." so they do not read as typed values.
- Console: Connect a CI provider says before Connect that connecting adds the named projects to scope, says why Connect is off while nothing is named, and adds an owner, group or project typed without Enter when the field loses focus.
- Console: the Invitation created link dialog asks "Close without copying the link?" on Escape, the close button or Done before the link is copied, like every other one-time secret.
- Docs: none (correctness fixes of existing pages)
