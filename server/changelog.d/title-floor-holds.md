### Fixed: a list's title column no longer drops under its comfort width when the frame is short

- The shared table gave a title of short names less than the width it gets in a wider frame, so the optional columns kept showing while the title was squeezed (the findings title read 213 px at 1280 px instead of 240). The title now holds the width it gets when room is spare, the other columns give way first, and the drops count the title at that width. This applies to every list that uses content sizing.
- Docs: none (layout fix, no behaviour to document)
