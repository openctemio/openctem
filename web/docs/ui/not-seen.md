# Not seen since

An open finding that later checks no longer report, never shown as fixed.

| Light                                                               | Dark                                                              |
| ------------------------------------------------------------------- | ----------------------------------------------------------------- |
| ![Not seen since, light](../images/visual-style/not-seen-light.png) | ![Not seen since, dark](../images/visual-style/not-seen-dark.png) |

**Use it** on a finding's row and page header, as an outline chip with the date
of the last sighting. A known exploited or P0 finding also gets one warning band
that asks for a retest (its button only for who may verify, where one can run).

**Do not use it** on a closed finding, or to lower priority, deadline or
severity styling. **Words**: "Not seen since {date}", "This does not mean it is
fixed"; never "gone", "resolved" or "no longer present".

**Component and tokens**: `NotSeenChip` in
`src/features/findings/components/cells/not-seen-chip.tsx`,
`FindingNotSeenBand` in
`src/features/findings/components/detail/finding-not-seen-band.tsx`; the rule is
in `src/features/findings/lib/not-seen.ts`.

**Held by** `src/features/findings/components/detail/__tests__/finding-not-seen-band.test.tsx`.
