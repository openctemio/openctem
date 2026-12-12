import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'

import { ErrorState } from '../error-state'

const PLAIN =
  'The server ran into a problem. Nothing was changed. Try again; if it keeps failing, report the problem.'

function apiError(message: string, statusCode: number) {
  return Object.assign(new Error(message), { statusCode })
}

describe('ErrorState title', () => {
  it('reads as a sentence, not "Couldn\'t load Programs"', () => {
    render(<ErrorState title="Programs" error={apiError('internal', 500)} />)
    expect(screen.getByText("Couldn't load programs")).toBeInTheDocument()
  })

  it('keeps an acronym', () => {
    render(<ErrorState title="SLA compliance" error={apiError('internal', 500)} />)
    expect(screen.getByText("Couldn't load SLA compliance")).toBeInTheDocument()
  })
})

describe('ErrorState message', () => {
  it('replaces a bare code from the server with the plain sentence', () => {
    render(<ErrorState title="threats" error={apiError('internal', 500)} />)
    expect(screen.getByText(PLAIN)).toBeInTheDocument()
    expect(screen.queryByText('internal')).toBeNull()
  })

  it('replaces a server failure even when it is a sentence', () => {
    render(<ErrorState title="threats" error={apiError('database is down right now', 503)} />)
    expect(screen.getByText(PLAIN)).toBeInTheDocument()
  })

  it('keeps a refusal the server explains in a sentence', () => {
    render(<ErrorState title="threats" error={apiError('The filter value is too long.', 400)} />)
    expect(screen.getByText('The filter value is too long.')).toBeInTheDocument()
  })

  it('a record that is not there says so, without Retry or the server text', () => {
    render(
      <ErrorState
        title="this cycle"
        error={apiError('cycle not found not found', 404)}
        onRetry={() => {}}
      />
    )
    expect(screen.getByText("Couldn't find this cycle")).toBeInTheDocument()
    expect(screen.queryByText('cycle not found not found')).toBeNull()
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
  })
})

describe('ErrorState for a record that is not there', () => {
  it('says so in plain words and leads back to the list the page names', () => {
    render(
      <ErrorState
        title="the task"
        error={apiError('task not found', 404)}
        onRetry={() => {}}
        back={{ href: '/remediation/tasks', label: 'Back to tasks' }}
      />
    )
    expect(screen.getByText("Couldn't find the task")).toBeInTheDocument()
    expect(
      screen.getByText(
        'It may have been deleted, the link may be out of date, or it may be outside what you can see.'
      )
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Back to tasks' })).toHaveAttribute(
      'href',
      '/remediation/tasks'
    )
    expect(screen.queryByText('task not found')).toBeNull()
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull()
  })

  it('offers no way back on a failure that is not a missing record', () => {
    render(
      <ErrorState
        title="the task"
        error={apiError('internal', 500)}
        back={{ href: '/remediation/tasks', label: 'Back to tasks' }}
      />
    )
    expect(screen.queryByRole('link', { name: 'Back to tasks' })).toBeNull()
  })
})
