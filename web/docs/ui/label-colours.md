# Label colours

Every colour that carries meaning (priority, severity, criticality, workflow status, machine
health, SLA, tags, chart series) comes from one token layer: `src/styles/theme.css`, with the
chart steps sourced from `src/lib/chart-palette.json`. Components read the tokens through
`src/lib/*-colors.ts` and `src/lib/chart-palette.ts`; nothing else picks a colour.

The numbers below are asserted in CI by `src/styles/__tests__/contrast.test.ts` and
`scripts/check-palette.mjs` (both themes), and new code is held to the rules by
`scripts/check-palette-drift.sh`.

## How each kind of value is encoded

| Kind                                                                                  | Encoding                                                                                               | Tokens                                           | Rendered by                                                          |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ | ------------------------------------------------ | -------------------------------------------------------------------- |
| Ordinal decision: priority P0-P3                                                      | one violet ramp stepped by lightness; P3 neutral; "not prioritised" is a hatch                         | `--viz-prio-0..3`, `--viz-prio-none`, `--prio-*` | `PriorityBadge`, charts via `seriesVar` / `seriesFill`               |
| Ordinal level that is not a problem: asset criticality, impact                        | brand ink by weight in badges (solid, tint, outline, muted, dashed none); a neutral ink ramp in charts | `--lvl-*`, `--viz-lvl-critical..low`             | `Tag` levels (`LEVEL_CLASS`), `CRITICALITY_CHART_COLORS`, `levelVar` |
| How much attention a scanned value needs: exposure, scope standing, HTTP status class | a tint per tone (danger, caution, ok, info, neutral, quiet) plus the family icon and the word          | `--tone-danger-*`, `--st-*`                      | `ToneChip` (`TONE_CLASS`), `FactChip` status tones                   |
| How bad: severity                                                                     | the five severity hues; marks and AA text                                                              | `--viz-sev-*`, `--sev-*`, `--sev-*-text`         | `SeverityBadge`, `severityVar`                                       |
| A work item's state                                                                   | a lozenge tint per category plus an icon, no edge; "New" is secondary text with a dashed circle        | `--st-*`                                         | `StatusLozenge`                                                      |
| A machine's state (runs, sensors, sync, SLA in charts)                                | an icon colour plus the word; ok, warn and down apart in lightness                                     | `--hl-*`                                         | `HealthStatus`; SLA chart series                                     |
| A user-chosen colour                                                                  | an 8px dot from 10 names                                                                               | `--tag-*`                                        | `Tag` swatch                                                         |
| Categories with no order                                                              | 8 fixed slots, never cycled, then "Other"                                                              | `--viz-cat-*`                                    | `categoricalVar`                                                     |

## Priority

| Step                    | Light     | Dark      |
| ----------------------- | --------- | --------- |
| P0                      | `#3e0d78` | `#ded3fe` |
| P1                      | `#5e0dbd` | `#baa5ff` |
| P2                      | `#7945df` | `#9a79f6` |
| P3                      | `#878e9a` | `#687284` |
| Not prioritised (hatch) | `#7d8799` | `#63728a` |

- The most urgent class has the most contrast with the surface: darkest on paper, lightest on ink.
- Each step is at least 0.10 OKLCH lightness from the next, so the order survives every
  colour-vision deficiency (lightness is the one channel they all keep); adjacent steps are at
  least 8 delta E apart under protanopia, deuteranopia and tritanopia, and every step is at least
  3:1 on the card, paper and raised surfaces.
- The box in a row is quieter than the mark: P0 is a pale violet fill with dark text, P1 a violet
  edge, P2 and P3 the plain border (P2 keeps violet text). Charts, dots and the glyph bars use the
  marks above.
- Priority is never drawn in a severity hue or the teal accent; criticality never takes a severity
  hue either.

![Priority ramp before](../images/label-colours/priority-ramp-before.png)
![Priority ramp after](../images/label-colours/priority-ramp-after.png)

## Chart rules

1. Ordinal keys keep their order (P0 first, critical first); the legend lists them in the same
   order with the value and share, so each segment is labelled directly.
2. Stacked segments are separated by a 2px gap of the card itself (bars) or a card-coloured edge
   (columns, areas), so two neighbouring steps never touch. Stacked areas are solid.
3. "none" (no value) is a hatch of the neutral step, never a hue (`seriesFill`, and an SVG pattern
   in recharts series).
4. Part-to-whole is one stacked bar, never a donut.
5. Hover outlines a segment in the foreground colour; keyboard focus shows the focus ring.
6. Every chart has a table view; colour is never the only cue.

![Dashboard before and after, light](../images/label-colours/dashboard-before-after-light.png)
![Dashboard before and after, dark](../images/label-colours/dashboard-before-after-dark.png)

## Families that share a row

| Pair                                                              | Minimum delta E (both themes) |
| ----------------------------------------------------------------- | ----------------------------- |
| health down vs severity critical                                  | 7                             |
| health warn vs severity high                                      | 10                            |
| tag violet vs any priority step                                   | 7                             |
| health ok, warn, down (each pair, worst colour-vision deficiency) | 7                             |

### Attention tones on asset lists

Exposure (Public is caution, Restricted neutral, Private and Isolated quiet, Unknown quiet and
dashed), scope standing (In scope ok, only when a scope entry covers the asset; Not in scope and
Guardrail hold caution; Excluded and Internal neutral; deny list danger) and HTTP status (2xx ok, 3xx info, 401/403 caution, other 4xx and 5xx danger)
share one set of tones, so the same colour means the same amount of attention in every column. The
icon tells the families apart and the word is always shown. Text on each tint is AA in both themes
(`contrast.test.ts`). Criticality keeps brand ink (a level, not a problem) and risk keeps the
severity hues.

State text never sits on its own 10% tint (`text-success` on `bg-success/10` is 4.38:1 in light
mode); use `StatusLozenge`, `HealthStatus` or `DueChip`.
