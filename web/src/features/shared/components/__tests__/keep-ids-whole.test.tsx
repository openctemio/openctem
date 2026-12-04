import { describe, it, expect, vi } from 'vitest'
import { render } from '@testing-library/react'
import { keepIdsWhole } from '../keep-ids-whole'
import { DetailHeader } from '../detail-sheet-layout'
import { Sheet, SheetContent } from '@/components/ui/sheet'

describe('keepIdsWhole', () => {
  it('keeps a CVE id on one line and the text unchanged', () => {
    const { container } = render(
      <p>{keepIdsWhole('Close MOVEit Transfer SQL injection (CVE-2023-34362)')}</p>
    )
    const id = container.querySelector('[data-slot="id-token"]')
    expect(id?.textContent).toBe('CVE-2023-34362')
    expect(id?.className).toContain('whitespace-nowrap')
    expect(container.textContent).toBe('Close MOVEit Transfer SQL injection (CVE-2023-34362)')
  })

  it('wraps GHSA and CWE ids, and leaves plain text alone', () => {
    const { container } = render(<p>{keepIdsWhole('GHSA-abcd-1234-wxyz and CWE-79 in lib-foo')}</p>)
    const ids = [...container.querySelectorAll('[data-slot="id-token"]')].map((e) => e.textContent)
    expect(ids).toEqual(['GHSA-abcd-1234-wxyz', 'CWE-79'])
    expect(keepIdsWhole('no ids in a-hyphenated-title')).toBe('no ids in a-hyphenated-title')
  })

  it('is applied to a drawer title', () => {
    const { baseElement } = render(
      <Sheet open>
        <SheetContent>
          <DetailHeader title="Upgrade OpenSSH (regreSSHion, CVE-2024-6387)" onClose={vi.fn()} />
        </SheetContent>
      </Sheet>
    )
    expect(baseElement.querySelector('[data-slot="id-token"]')?.textContent).toBe('CVE-2024-6387')
  })
})
