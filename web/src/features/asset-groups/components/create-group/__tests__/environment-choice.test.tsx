import { describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { BasicInfoStep } from '../basic-info-step'
import { DEFAULT_CREATE_GROUP_FORM } from '../types'

vi.mock('../../business-unit-field', () => ({ BusinessUnitField: () => null }))

/**
 * The environment of a group is a short single choice, so it is the kit's
 * ChoiceGroup (stacked rows on a phone, a label never cut). It was four tiles
 * in a four-column grid: at 390 px "Development" ran 5 px past its tile (edit
 * dialog; layout detector, 2026-12-19).
 */
describe('group environment choice', () => {
  it('offers the four environments as one radio group', () => {
    const onChange = vi.fn()
    render(<BasicInfoStep data={DEFAULT_CREATE_GROUP_FORM} onChange={onChange} />)
    const group = screen.getByRole('radiogroup', { name: 'Environment' })
    expect(group.querySelectorAll('[role="radio"]')).toHaveLength(4)
    fireEvent.click(screen.getByRole('radio', { name: 'Development' }))
    expect(onChange).toHaveBeenCalledWith({ environment: 'development' })
  })
})
