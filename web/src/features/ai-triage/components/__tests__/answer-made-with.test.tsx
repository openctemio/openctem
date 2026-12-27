import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AnswerMadeWith } from '../answer-made-with'

const settings = {
  product: 'v0.37.0',
  provider: 'openai_compatible',
  model: 'local-model',
  ceiling: 'internal',
  masked: ['hosts', 'emails', 'secrets'],
}

// server/docs/specs/ai-answer-settings.md R8
describe('What an answer was made with', () => {
  it('is closed until it is clicked, and says it in words', async () => {
    render(<AnswerMadeWith settings={settings} />)
    expect(screen.getByText('local-model')).not.toBeVisible()
    await userEvent.click(screen.getByText('What it was answered with'))
    for (const text of [
      'v0.37.0',
      'OpenAI-compatible server',
      'local-model',
      'Internal',
      'Host names and domains, E-mail addresses, Secrets',
    ])
      expect(screen.getByText(text)).toBeVisible()
  })

  it('says when nothing was masked', async () => {
    render(<AnswerMadeWith settings={{ ...settings, masked: [] }} />)
    await userEvent.click(screen.getByText('What it was answered with'))
    expect(screen.getByText('Nothing')).toBeVisible()
  })

  it('is not there for an older answer or a reader who does not get it', () => {
    const { container } = render(<AnswerMadeWith settings={undefined} />)
    expect(container).toBeEmptyDOMElement()
  })

  it('shows the name of a model as plain text with hidden characters made visible', () => {
    render(<AnswerMadeWith settings={{ ...settings, model: 'a\u202Eb<b>x</b>' }} />)
    expect(screen.getByText('a\\u{202E}b<b>x</b>')).toBeInTheDocument()
  })
})
