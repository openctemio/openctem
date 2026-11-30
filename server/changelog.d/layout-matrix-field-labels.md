### Changed: layout matrix checks list toolbars and field labels

- `toolbarFields` fails a list toolbar that holds more than one text field: a list has one search, and an add field belongs in the list's add surface.
- `unlabelledField` fails a text field with no visible label (a bound label, a wrapping label or `aria-labelledby` text on screen). A search box, a named field with its search icon drawn inside it, is the one exception.
- Docs: none (test harness only; the kinds are listed at the top of web/e2e/helpers/layout-matrix.ts)
