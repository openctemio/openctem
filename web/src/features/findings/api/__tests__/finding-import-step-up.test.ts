import { beforeEach, describe, expect, it, vi } from 'vitest'

const csrfFetch = vi.fn()
const requestStepUp = vi.fn()
vi.mock('@/lib/api/client', () => ({ csrfFetch: (...a: unknown[]) => csrfFetch(...a) }))
vi.mock('@/lib/api/step-up', async (load) => ({
  ...(await load<typeof import('@/lib/api/step-up')>()),
  requestStepUp: (...a: unknown[]) => requestStepUp(...a),
}))

import { importFindings } from '../finding-import-api'

const refused = () =>
  new Response(
    JSON.stringify({ code: 'STEP_UP_REQUIRED', message: 'Confirm your identity to continue' }),
    { status: 403 }
  )
const file = new File(['x'], 'scan.nessus')

describe('an import that asks the person to confirm who they are', () => {
  beforeEach(() => {
    csrfFetch.mockReset()
    requestStepUp.mockReset()
  })

  it('sends the same upload once more after the confirmation', async () => {
    csrfFetch
      .mockResolvedValueOnce(refused())
      .mockResolvedValueOnce(new Response(JSON.stringify({ dry_run: false }), { status: 200 }))
    requestStepUp.mockResolvedValue(true)
    await expect(importFindings({ file, dryRun: false })).resolves.toMatchObject({ dry_run: false })
    expect(csrfFetch).toHaveBeenCalledTimes(2)
  })

  it('stops when the person cancels, and never asks twice', async () => {
    csrfFetch.mockImplementation(async () => refused())
    requestStepUp.mockResolvedValue(false)
    await expect(importFindings({ file, dryRun: false })).rejects.toThrow('Confirm your identity')
    expect(csrfFetch).toHaveBeenCalledTimes(1)
    requestStepUp.mockResolvedValue(true)
    await expect(importFindings({ file, dryRun: false })).rejects.toThrow('Confirm your identity')
    expect(csrfFetch).toHaveBeenCalledTimes(3)
    expect(requestStepUp).toHaveBeenCalledTimes(2)
  })
})
