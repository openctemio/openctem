import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { FindingDetail } from '../../../types'

const granted = new Set<string>()
vi.mock('@/context/permission-provider', () => ({
  usePermissionsSafe: () => ({ hasPermission: (p: string) => granted.has(p) }),
}))

import { findingTypeSections } from '../finding-type-details'

const finding = (packageId?: string) =>
  ({
    id: 'f1',
    source: 'sca',
    component: { packageId, name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
  }) as unknown as FindingDetail

beforeEach(() => granted.clear())

describe('affected package of a finding', () => {
  it('opens the page of the package', () => {
    granted.add('assets:components:read')
    render(<>{findingTypeSections(finding('p1'))}</>)
    expect(screen.getByRole('link', { name: 'lodash@4.17.15' })).toHaveAttribute(
      'href',
      '/components/p1'
    )
  })

  it('is plain text for a person who may not read components', () => {
    render(<>{findingTypeSections(finding('p1'))}</>)
    expect(screen.getByText('lodash@4.17.15')).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  })

  it('is plain text when the server does not say which package it is', () => {
    granted.add('assets:components:read')
    render(<>{findingTypeSections(finding())}</>)
    expect(screen.getByText('lodash@4.17.15')).toBeInTheDocument()
    expect(screen.queryByRole('link')).toBeNull()
  })
})
