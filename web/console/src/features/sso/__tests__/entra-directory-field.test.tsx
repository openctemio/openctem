import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useState } from 'react'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { SWRConfig } from 'swr'

const adminFetch = vi.hoisted(() => vi.fn())
vi.mock('@console/lib/admin-api/client', () => ({
  adminFetch,
  AdminApiError: class extends Error {},
}))

import { EntraDirectoryField, type EntraDirectoryValue } from '../components/entra-directory-field'

const OLD = 'aaaaaaaa-1111-2222-3333-444444444444'
const NEW = 'bbbbbbbb-1111-2222-3333-444444444444'
let last: EntraDirectoryValue | undefined

function Form({ saved }: { saved?: EntraDirectoryValue }) {
  const [value, setValue] = useState<EntraDirectoryValue>(saved ?? { directory: '', domain: '' })
  return (
    <SWRConfig value={{ provider: () => new Map() }}>
      <EntraDirectoryField
        tenantId="o1"
        value={value}
        saved={saved}
        onChange={(v) => {
          last = v
          setValue(v)
        }}
      />
      <button>Next</button>
    </SWRConfig>
  )
}

const field = () => screen.getByLabelText('Directory ID or domain')

describe('EntraDirectoryField', () => {
  beforeEach(() => {
    adminFetch.mockReset()
    last = undefined
  })

  it('shows the directory of a domain before anything is saved', async () => {
    adminFetch.mockResolvedValue({ domain: 'example.com', directory_id: OLD })
    render(<Form />)
    await userEvent.type(field(), 'Example.com')
    await userEvent.tab()
    await waitFor(() => expect(field()).toHaveValue(OLD))
    expect(screen.getByText('This is the directory of example.com.')).toBeInTheDocument()
    expect(adminFetch).toHaveBeenCalledExactlyOnceWith('/tenants/o1/sso/entra-directory', {
      method: 'POST',
      body: { domain: 'Example.com' },
    })
    expect(last).toEqual({ directory: OLD, domain: 'example.com' })
  })

  it('asks nothing for a GUID', async () => {
    render(<Form />)
    await userEvent.type(field(), OLD)
    await userEvent.tab()
    expect(adminFetch).not.toHaveBeenCalled()
    expect(last).toEqual({ directory: OLD, domain: '' })
  })

  it('keeps the text and says why when no directory was found', async () => {
    adminFetch.mockRejectedValue(new Error('No directory was found'))
    render(<Form />)
    await userEvent.type(field(), 'unknown.example.com')
    await userEvent.tab()
    expect(await screen.findByText(/No directory was found|Could not look up/)).toBeInTheDocument()
    expect(field()).toHaveValue('unknown.example.com')
    expect(field()).toHaveAttribute('aria-invalid', 'true')
  })

  it('says that the domain moved and changes nothing', async () => {
    adminFetch.mockResolvedValue({ domain: 'example.com', directory_id: NEW })
    render(<Form saved={{ directory: OLD, domain: 'example.com' }} />)
    expect(await screen.findByTestId('entra-directory-moved')).toHaveTextContent(NEW)
    expect(field()).toHaveValue(OLD)
    expect(last).toBeUndefined()
  })

  it('says nothing when the domain still names the saved directory, or none was saved', async () => {
    adminFetch.mockResolvedValue({ domain: 'example.com', directory_id: OLD })
    const view = render(<Form saved={{ directory: OLD, domain: 'example.com' }} />)
    await waitFor(() => expect(adminFetch).toHaveBeenCalledTimes(1))
    expect(screen.queryByTestId('entra-directory-moved')).toBeNull()
    view.unmount()
    render(<Form saved={{ directory: OLD, domain: '' }} />)
    expect(adminFetch).toHaveBeenCalledTimes(1)
  })
})
