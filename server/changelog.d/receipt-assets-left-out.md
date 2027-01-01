### Fixed: the imports list says how many assets an upload left out

An upload that stored only part of its assets was listed without any sign of
it. The receipt now carries the count (`errors[].code` `assets_left_out` with
`count`) and the imports list shows it. A file with more problems than the
parser lists may be counted short. Receipts made before this change show no
count.

- Docs: none (the list explains itself)
