/**
 * Cancelling the "Create a task from a query" dialog must not clear the rows
 * the person picked (they may choose another action for the same rows).
 */
import { describe, expect, it, vi } from 'vitest'
import { act, render, renderHook, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import type { ReactNode } from 'react'

const dialog = vi.hoisted(() => ({ close: undefined as undefined | ((o: boolean) => void) }))
vi.mock('@/features/remediation-hub/components/create-task-from-query-dialog', () => ({
  CreateTaskFromQueryDialog: ({ onOpenChange }: { onOpenChange: (o: boolean) => void }) => {
    dialog.close = onOpenChange
    return <button onClick={() => onOpenChange(false)}>Cancel dialog</button>
  },
}))
vi.mock('@/features/remediation-hub/api/task-query-api', () => ({
  taskQueryApi: {
    fromFilters: vi.fn(async () => ({ query: 'findings where x', ignored: [] })),
  },
}))
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({ t: (_k: string, f?: string) => f ?? '' }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => true }),
}))
vi.mock('@/features/integrations/api/use-tenant-modules', () => ({ useModuleEnabled: () => true }))

import { useVulnActions } from '../components/actions/use-vuln-actions'

describe('create task from a query', () => {
  it('keeps the selection when the dialog is cancelled', async () => {
    const onDone = vi.fn()
    const { result } = renderHook(() => useVulnActions(onDone))
    await act(async () => {
      await result.current.createTask(
        { cveIds: ['CVE-2099-1'], filters: {} } as unknown as Parameters<
          typeof result.current.createTask
        >[0],
        'Fix it'
      )
    })
    render(<>{result.current.dialogs as ReactNode}</>)
    await userEvent.setup().click(screen.getByText('Cancel dialog'))
    expect(onDone).not.toHaveBeenCalled()
  })
})
