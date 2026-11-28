import { describe, expect, it } from 'vitest'
import { render, screen } from '@testing-library/react'
import { Plus } from 'lucide-react'
import { Button } from '../button'

describe('Button look', () => {
  it('the filled button uses the button fill token (toned paper in dark), not the raw primary', () => {
    render(<Button>Save</Button>)
    const b = screen.getByRole('button', { name: 'Save' })
    expect(b.className).toMatch(/\bbg-primary-fill\b/)
    expect(b.className).toMatch(/\bhover:bg-primary-fill-hover\b/)
    expect(b.className).not.toMatch(/(^|\s)bg-primary(\s|$)/)
  })

  it('an icon takes the button gap only: a margin on the icon is cancelled', () => {
    render(
      <Button>
        <Plus className="me-2 h-4 w-4" />
        Add
      </Button>
    )
    const b = screen.getByRole('button', { name: 'Add' })
    expect(b.className).toContain('[&>svg]:mx-0')
    expect(b.className).toContain('gap-1.5')
  })
})
