import type { Locator } from '@playwright/test'

/**
 * The height a finger can hit: below 768px a kit button is drawn at the live
 * UI's height (36, small 32) and carries an invisible 44px-tall touch target
 * (its ::before box; "Sizes" in web/docs/ui-style-contract.md). Returns the
 * larger of the drawn box and that target.
 */
export async function touchTargetHeight(control: Locator): Promise<number> {
  return control.evaluate((el) => {
    const drawn = el.getBoundingClientRect().height
    const target = parseFloat(getComputedStyle(el, '::before').height)
    return Math.max(drawn, Number.isFinite(target) ? target : 0)
  })
}

/**
 * How far a finger reaches a control: from its middle, the run of points in
 * each direction that land on it (`elementFromPoint`), up to 60 px. Unlike
 * `touchTargetHeight` it sees a target that something else covers or cuts.
 */
export async function touchReach(control: Locator): Promise<{ width: number; height: number }> {
  await control.evaluate((el) => el.scrollIntoView({ block: 'center' }))
  return control.evaluate((el) => {
    // A checkbox in its label is hit through the label.
    const owner = el.closest('label') ?? el
    const box = el.getBoundingClientRect()
    const x = box.x + box.width / 2
    const y = box.y + box.height / 2
    const on = (dx: number, dy: number) => {
      const hit = document.elementFromPoint(x + dx, y + dy)
      return !!hit && owner.contains(hit)
    }
    const run = (dx: number, dy: number) => {
      let n = 0
      while (n < 60 && on(dx * (n + 1), dy * (n + 1))) n++
      return n
    }
    if (!on(0, 0)) return { width: 0, height: 0 }
    return { width: run(-1, 0) + run(1, 0) + 1, height: run(0, -1) + run(0, 1) + 1 }
  })
}
