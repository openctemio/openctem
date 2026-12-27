import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { findIconButtons } from '../../../../scripts/icon-buttons.mjs'

/**
 * Icon-only buttons are squares at every size, and a square holds no label
 * ("Sizes" in web/docs/ui-style-contract.md). A <Button> whose content is only
 * an icon takes an icon size (icon, icon-sm, icon-seg, icon-corner, xs); one that is
 * icon-only below a breakpoint sets iconOnlyBelow; one that shows a label at
 * any width takes a text size (default, sm, lg): a label in a square runs past
 * the button and the next box that clips cuts it. Fix with
 * `node scripts/icon-buttons.mjs --write`.
 */

// Fixed by its own pull request (the tool settings layout); drop the entry
// when that lands.
const IN_FLIGHT = ['src/features/sensors/components/tool-settings-list.tsx:']

describe('icon-only buttons', () => {
  it('every icon-only Button has a square size, and no labelled Button has one', () => {
    const { report } = findIconButtons(path.resolve(__dirname, '../../../..'))
    expect(report.filter((l: string) => !IN_FLIGHT.some((f) => l.startsWith(f)))).toEqual([])
  }, 60_000)
})
