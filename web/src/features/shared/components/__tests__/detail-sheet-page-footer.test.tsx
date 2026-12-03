/**
 * One footer for "open the record's page" in every drawer: the shared
 * DetailSheetPageFooter (a filled button with the page icon). The remediation
 * task drawer drew a plain text link while the finding drawer had the button.
 */
import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { DetailSheetPageFooter } from '../detail-sheet-layout'

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    if (statSync(full).isDirectory()) {
      if (name === '__tests__' || name === 'node_modules') continue
      sources(full, out)
    } else if (name.endsWith('.tsx')) out.push(full)
  }
  return out
}

describe('DetailSheetPageFooter', () => {
  it('is a filled link button when given the page address', () => {
    render(<DetailSheetPageFooter href="/remediation/tasks/t-1" position={<span>1 of 9</span>} />)
    const link = screen.getByRole('link', { name: 'Open full page' })
    expect(link).toHaveAttribute('href', '/remediation/tasks/t-1')
    expect(link).toHaveAttribute('data-variant', 'default')
    expect(screen.getByText('1 of 9')).toBeInTheDocument()
  })

  it('never renders a script address as a link', () => {
    render(<DetailSheetPageFooter href="javascript:alert(1)" />)
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('runs onOpen and takes its own label', async () => {
    const onOpen = vi.fn()
    render(<DetailSheetPageFooter onOpen={onOpen} label="Open full details" />)
    await userEvent.click(screen.getByRole('button', { name: 'Open full details' }))
    expect(onOpen).toHaveBeenCalled()
  })

  it('is the only way a drawer opens its full page', () => {
    const offenders: string[] = []
    for (const file of sources(join(process.cwd(), 'src'))) {
      if (file.endsWith('detail-sheet-layout.tsx')) continue
      const src = readFileSync(file, 'utf8')
      for (const m of src.matchAll(/<DetailSheetFooter[\s\S]*?<\/DetailSheetFooter>/g)) {
        if (/openFullPage|openFullDetails/.test(m[0]))
          offenders.push(file.slice(process.cwd().length + 1))
      }
    }
    expect(offenders).toEqual([])
  })
})
