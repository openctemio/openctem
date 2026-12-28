import { describe, expect, it } from 'vitest'
import { fireEvent, render, screen } from '@testing-library/react'

import { ViaLine } from '../via-line'
import { readVia, viaSentence, type ApiVia } from '../../lib/via'
import { getDictionary, translate } from '@/lib/i18n'

const claude: ApiVia = { kind: 'connected', name: 'Claude', verified: true }
const vi = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate(getDictionary('vi'), key, fallback, vars)
const en = (key: string, fallback?: string, vars?: Record<string, string | number>) =>
  translate(getDictionary('en'), key, fallback, vars)

const text = () => screen.getByTestId('via-line').textContent

describe('ViaLine: a person through an AI', () => {
  it('names the person first, then the application, then one mark', () => {
    render(<ViaLine person="Le Ha" via={claude} />)
    expect(text()).toBe('Le Ha, via Claude, AI application')
    expect(screen.getAllByTestId('ai-badge')).toHaveLength(1)
    expect(screen.getByTestId('ai-badge')).toHaveTextContent('AI application')
  })

  it('says when nobody vouches for the application, and only then', () => {
    const { rerender } = render(<ViaLine person="Le Ha" via={{ ...claude, verified: false }} />)
    expect(screen.getByTestId('ai-badge')).toHaveTextContent('AI application, not verified')
    // Unknown on records older than labels: neither claim.
    rerender(<ViaLine person="Le Ha" via={{ kind: 'connected', name: 'Claude' }} />)
    expect(screen.getByTestId('ai-badge').textContent).toBe('AI application')
  })

  it('marks an AI agent as one', () => {
    render(<ViaLine person="Le Ha" via={{ kind: 'ai_agent', name: 'Pentest', verified: true }} />)
    expect(text()).toBe('Le Ha, via Pentest, AI agent')
  })

  it('an AI agent that ran by itself comes first; a press tells who answers for it', () => {
    const via: ApiVia = {
      kind: 'ai_agent',
      name: 'Pentest',
      automatic: true,
      person: { id: 'u1', name: 'Le Ha' },
    }
    render(<ViaLine person="Le Ha" via={via} />)
    expect(text()).toBe('Pentest, ran by itself, AI agent')
    expect(screen.queryByText(/Le Ha/)).toBeNull()
    const hint = screen.getByRole('button', { name: /ran by itself/ })
    fireEvent.pointerDown(hint, { pointerType: 'touch' })
    fireEvent.click(hint)
    expect(screen.getAllByText('Le Ha is responsible for this AI agent.').length).toBeGreaterThan(0)
    expect(viaSentence(vi, 'Lê Hà', via)).toBe('Pentest, tự chạy')
  })

  it('only the name is bold, whoever comes first', () => {
    const pentest: ApiVia = {
      kind: 'ai_agent',
      name: 'Pentest',
      person: { id: 'u1', name: 'Le Ha' },
    }
    const weightOf = (words: string | RegExp) =>
      screen.getByText(words).closest('.font-medium, .font-normal')?.className
    const { rerender } = render(<ViaLine person="Le Ha" via={pentest} />)
    expect(weightOf('Le Ha')).toContain('font-medium')
    expect(weightOf(', via Pentest')).toContain('font-normal')
    for (const person of [pentest.person, undefined]) {
      rerender(<ViaLine via={{ ...pentest, automatic: true, person }} />)
      expect(weightOf('Pentest')).toContain('font-medium')
      expect(weightOf(', ran by itself')).toContain('font-normal')
    }
  })

  it('without a person who answers there is nothing to press', () => {
    render(<ViaLine via={{ kind: 'ai_agent', name: 'Pentest', automatic: true }} />)
    expect(text()).toBe('Pentest, ran by itself, AI agent')
    expect(screen.queryByRole('button')).toBeNull()
  })

  it('an API key is named and is not an AI', () => {
    const key: ApiVia = { kind: 'api_key', name: 'nightly-import', verified: true }
    const { rerender } = render(<ViaLine person="Le Ha" via={key} />)
    expect(text()).toBe('Le Ha, via API key nightly-import')
    expect(screen.queryByTestId('ai-badge')).toBeNull()
    rerender(<ViaLine via={key} />)
    expect(text()).toBe('API key nightly-import')
  })

  it('a suggestion a person applied is not something done through the AI', () => {
    const via: ApiVia = { kind: 'ai_agent', name: 'Pentest', suggested: true }
    render(<ViaLine person="Tran Minh" via={via} />)
    expect(text()).toBe('Tran Minh, on a suggestion from Pentest, AI agent')
  })

  it('a kind it does not know is marked, never passed off as a person', () => {
    render(<ViaLine person="Le Ha" via={{ kind: 'something_new', name: 'X' }} />)
    expect(screen.getByTestId('ai-badge')).toBeInTheDocument()
  })

  it('shows the chosen name as text, with hidden characters visible', () => {
    const { container } = render(
      <ViaLine person="Le Ha" via={{ ...claude, name: '<img src=x>\u202Eevil' }} />
    )
    expect(container.querySelector('img')).toBeNull()
    expect(text()).toContain('<img src=x>\\u{202E}evil')
  })

  it('the same sentence in words, in both languages, with "via" once', () => {
    expect(viaSentence(en, 'Le Ha', claude)).toBe('Le Ha, via Claude')
    expect(viaSentence(vi, 'Lê Hà', claude)).toBe('Lê Hà, qua Claude')
    expect(viaSentence(vi, 'Lê Hà', { kind: 'api_key', name: 'nightly-import' })).toBe(
      'Lê Hà, qua khóa API nightly-import'
    )
    expect(
      viaSentence(vi, 'Trần Minh', { kind: 'ai_agent', name: 'Pentest', suggested: true })
    ).toBe('Trần Minh, theo gợi ý của Pentest')
    expect(viaSentence(vi, '', { kind: 'ai_agent', name: 'Pentest' })).toBe('Pentest')
  })
})

describe('readVia', () => {
  it('takes the label of the API as it is', () => {
    const via = {
      id: 'l1',
      kind: 'ai_agent',
      name: 'Pentest',
      verified: true,
      person: { id: 'u1', name: 'Le Ha' },
    }
    expect(readVia(via)).toMatchObject(via)
  })

  it('no label is no label', () => {
    for (const v of [undefined, null, '', 'Claude', [], {}, { kind: 'connected' }]) {
      expect(readVia(v)).toBeUndefined()
    }
  })
})
