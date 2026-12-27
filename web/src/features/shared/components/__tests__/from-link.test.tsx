import { describe, expect, it, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { SWRConfig } from 'swr'

// "From: <name>": the back link a context link carries. Only a known kind
// with a UUID is read; a name the API refuses (another tenant, out of scope)
// shows the kind alone.
let from: string | null = null
const get = vi.fn()
vi.mock('@/hooks/use-url-param', () => ({ useUrlParam: () => from }))
vi.mock('@/context/tenant-provider', () => ({ useTenant: () => ({ currentTenant: { id: 't' } }) }))
vi.mock('@/lib/api/client', () => ({ get: (url: string) => get(url) }))

import { APP_BAR_FROM_ID } from '@/components/layout/header-controls'
import { FromLink } from '../from-link'

const A = '11111111-1111-4111-8111-111111111111'

function renderLink() {
  return render(
    <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
      <FromLink />
    </SWRConfig>
  )
}

describe('FromLink', () => {
  beforeEach(() => get.mockReset())

  it('renders nothing and reads nothing for an invalid value', () => {
    for (const v of [null, 'asset:nope', `user:${A}`, 'javascript:alert(1)']) {
      from = v
      const { unmount } = renderLink()
      expect(screen.queryByTestId('from-link')).toBeNull()
      unmount()
    }
    expect(get).not.toHaveBeenCalled()
  })

  it('names the object and links back to it', async () => {
    from = `asset_group:${A}`
    get.mockResolvedValue({ name: 'Payments' })
    renderLink()
    await waitFor(() => expect(screen.getByTestId('from-link')).toHaveTextContent('Payments'))
    expect(get).toHaveBeenCalledWith(`/api/v1/asset-groups/${A}`)
    expect(screen.getByTestId('from-link')).toHaveAttribute('href', `/assets/groups/${A}`)
  })

  it('is drawn in the app bar, so it takes no row of the page', async () => {
    from = `asset_group:${A}`
    get.mockResolvedValue({ name: 'Payments' })
    const bar = document.createElement('div')
    bar.id = APP_BAR_FROM_ID
    document.body.append(bar)
    try {
      const { container } = renderLink()
      await waitFor(() => expect(bar).toHaveTextContent('Payments'))
      expect(container).toBeEmptyDOMElement()
    } finally {
      bar.remove()
    }
  })

  it('shows only the kind when the API gives no name', async () => {
    from = `sensor:${A}`
    get.mockResolvedValue({})
    renderLink()
    await waitFor(() => expect(screen.getByTestId('from-link')).toHaveTextContent('Sensor'))
    expect(screen.getByTestId('from-link')).toHaveAttribute('href', `/sensors?sensor=${A}`)
  })
})
