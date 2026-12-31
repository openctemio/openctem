/**
 * The row's controls always have their room: a content-sized column of
 * buttons is never narrower than the buttons drawn in it, even when the
 * measured copy missed them (the "..." menu was cut off at the table's edge).
 */
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { act, render, waitFor } from '@testing-library/react'
import { useEffect, useState } from 'react'
import type { ColumnDef } from '@tanstack/react-table'
import { DataTable } from '../data-table'

type Row = { id: string; name: string }
const data: Row[] = [{ id: '1', name: 'one' }]

/**
 * jsdom lays nothing out: give the frame a width, the measured copy a column
 * that missed the button (40 px) and the drawn button its size (120 px).
 */
const saved = {
  client: Object.getOwnPropertyDescriptor(Element.prototype, 'clientWidth')!,
  offset: Object.getOwnPropertyDescriptor(HTMLElement.prototype, 'offsetWidth')!,
  rect: Element.prototype.getBoundingClientRect,
}
beforeEach(() => {
  Element.prototype.getBoundingClientRect = () => ({ width: 40, height: 20 }) as DOMRect
  Object.defineProperty(Element.prototype, 'clientWidth', { configurable: true, get: () => 900 })
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', {
    configurable: true,
    get(this: HTMLElement) {
      return this.tagName === 'BUTTON' ? 120 : 0
    },
  })
})
afterEach(() => {
  Element.prototype.getBoundingClientRect = saved.rect
  Object.defineProperty(Element.prototype, 'clientWidth', saved.client)
  Object.defineProperty(HTMLElement.prototype, 'offsetWidth', saved.offset)
})

const actionsWidth = (container: HTMLElement) =>
  parseInt(container.querySelector<HTMLElement>('th[data-column-id="actions"]')!.style.width, 10)

const columnsWith = (cell: () => React.ReactNode): ColumnDef<Row>[] => [
  { accessorKey: 'name', header: 'Name', meta: { kind: 'name' } },
  { id: 'actions', header: '', meta: { kind: 'actions' }, cell },
]

describe('DataTable row controls', () => {
  it('holds the column at the buttons drawn in it', async () => {
    const columns = columnsWith(() => <button type="button">more</button>)
    const { container } = render(<DataTable columns={columns} data={data} getRowId={(r) => r.id} />)
    await waitFor(() => expect(actionsWidth(container)).toBeGreaterThanOrEqual(120))
  })

  it('holds it for a button the cell draws later on its own', async () => {
    let show: () => void = () => {}
    function Late() {
      const [on, setOn] = useState(false)
      useEffect(() => {
        show = () => setOn(true)
      }, [])
      // A placeholder keeps the cell from counting as empty.
      return on ? <button type="button">more</button> : <span />
    }
    const columns = columnsWith(() => <Late />)
    const { container } = render(<DataTable columns={columns} data={data} getRowId={(r) => r.id} />)
    act(() => show())
    await waitFor(() => expect(actionsWidth(container)).toBeGreaterThanOrEqual(120))
  })
})
