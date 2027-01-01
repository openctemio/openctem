import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import vn from '@/lib/i18n/dictionaries/vi/assets.json'

import { AssetCategoriesView } from '../asset-categories-view'

const dict = vn as Record<string, string>
vi.mock('@/context/i18n-provider', () => ({
  useTranslation: () => ({
    t: (key: string, fallback?: string) => dict[key] ?? fallback ?? key,
  }),
}))
vi.mock('../../assets-section-tabs', () => ({ AssetsSectionTabs: () => null }))
vi.mock('../../inventory/inventory-add-button', () => ({ InventoryAddButton: () => null }))
vi.mock('../../inventory/inventory-asset-forms', () => ({
  useInventoryAssetForms: () => ({ openCreate: () => {}, dialogs: null }),
}))
vi.mock('@/lib/permissions', async (orig) => ({
  ...(await orig<typeof import('@/lib/permissions')>()),
  usePermissions: () => ({ can: () => false }),
}))
vi.mock('../../../api/use-asset-dedup', () => ({ useDedupReviews: () => ({ data: undefined }) }))
vi.mock('../../../api/use-inventory-overview', () => ({
  useInventoryOverview: () => ({ rows: [], isLoading: false, mutate: () => {} }),
}))
vi.mock('@/features/asset-types/api/use-asset-type-registry', () => ({
  useAssetTypeRegistry: () => ({
    registry: {
      lenses: [
        {
          id: 'external_surface',
          label: 'External surface',
          description:
            'Internet-facing names, addresses, certificates, services and web endpoints.',
        },
      ],
      types: [],
    },
    isLoading: false,
  }),
}))

describe('AssetCategoriesView', () => {
  it('names each category and says what it holds in the reader language', () => {
    render(<AssetCategoriesView />)
    expect(screen.getByText(dict['assets.lens.external_surface'])).toBeInTheDocument()
    expect(screen.getByText(dict['assets.lensDescription.external_surface'])).toBeInTheDocument()
    expect(screen.queryByText('External surface')).not.toBeInTheDocument()
  })
})
