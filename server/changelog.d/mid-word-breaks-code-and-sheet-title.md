### Fixed: addresses, variable names and values no longer split inside a word

- Detail sheet and record page titles that hold an address ("https://app.example.com") wrap after a dot
  or a slash, not inside the last word.
- Redirect addresses on the console's Social login page, environment variable names, links, keys and
  other code values wrap at their separators (`/`, `_`, `.`, `-`) and break inside a part only when that
  part alone is wider than the line.
- A label and value list in a narrow card stacks the value under its label instead of squeezing it to a
  few letters ("6 months ago" no longer reads "6 / month / s ago").
- Docs: none (layout fix, no behaviour or setting changes)
