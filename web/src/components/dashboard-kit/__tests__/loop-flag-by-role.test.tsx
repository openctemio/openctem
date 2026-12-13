/**
 * UX-019: the CTEM loop never asks a person to do what their role cannot:
 * "Designate crown jewels" is offered to someone who may designate them, and
 * a viewer reads the fact ("No crown jewels designated yet") instead.
 */
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { StagesResult } from '../types'

const perm = vi.hoisted(() => ({ canDesignate: false }))
vi.mock('@/lib/permissions/route-gate', () => ({
  passesRouteGate: () => perm.canDesignate,
}))

import { LoopViz } from '../loop-viz'

const loop: StagesResult = {
  shape: 'stages',
  focus: 0,
  stages: [
    {
      key: 'scope',
      label: 'Scoping',
      value: 0,
      unit: 'count',
      state: 'warn',
      drill: '/crown-jewels',
      flag_key: 'dashboards.loop.flag.designate_crown_jewels',
    },
  ],
}

describe('LoopViz flag by role', () => {
  it('shows a viewer the fact, not the action', () => {
    perm.canDesignate = false
    render(<LoopViz result={loop} />)
    expect(screen.queryByTestId('stage-act-here')).toBeNull()
    expect(screen.getByText('No crown jewels designated yet')).toBeInTheDocument()
    expect(screen.queryByText('Designate crown jewels')).toBeNull()
  })
  it('offers the action to someone who may take it', () => {
    perm.canDesignate = true
    render(<LoopViz result={loop} />)
    expect(screen.getByTestId('stage-act-here')).toHaveTextContent('Designate crown jewels')
  })
})
