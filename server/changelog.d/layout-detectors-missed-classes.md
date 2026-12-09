### Added: layout checks for six defect classes the matrix missed

- The web layout matrix reports text running under a row's action or decision buttons, text drawn under
  12 px after zoom or scaling, i18n templates and keys printed raw, blank name cells and titles, code
  values split inside a word, and numbers of five or more digits without grouping
  (`web/e2e/helpers/text-classes.ts`). They are reported only until a sweep over every covered route
  has fixed or recorded what they find.
- Docs: none (test tooling for contributors; the kinds are described in the helper)
