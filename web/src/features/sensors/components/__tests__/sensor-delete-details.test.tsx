import { render, renderHook, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { CONFIRM_MAX_CONSEQUENCES } from '@/components/confirm-dialog'
import { RemoveSensorProgram, useSensorDeleteConsequences } from '../sensor-delete-details'

describe('what deleting a sensor does', () => {
  it.each([false, true])('keeps the list short enough for the dialog (several: %s)', (many) => {
    const { result } = renderHook(() => useSensorDeleteConsequences(many))
    expect(result.current.length).toBeGreaterThan(0)
    expect(result.current.length).toBeLessThanOrEqual(CONFIRM_MAX_CONSEQUENCES)
  })

  it.each([
    [false, /The program keeps running on its host until you run this there/],
    [true, /The programs keep running on their hosts until you run this there/],
  ])('says that the program runs on until the command is run (several: %s)', (many, text) => {
    render(<RemoveSensorProgram many={many} />)
    expect(screen.getByText(text)).toBeInTheDocument()
    expect(screen.getByRole('region', { name: 'Remove command' })).toHaveTextContent(
      'docker rm -f openctem-sensor'
    )
    expect(screen.getByRole('button', { name: /copy/i })).toBeInTheDocument()
  })
})
