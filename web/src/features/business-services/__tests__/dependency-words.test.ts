import { describe, expect, it } from 'vitest'
import vi from '@/lib/i18n/dictionaries/vi/businessServices.json'
import { DEPENDENCY_TYPES, dependencyLabel } from '../api/business-service-assets'

describe('how a service uses an asset', () => {
  const t = (key: string, fallback: string) => (vi as Record<string, string>)[key] ?? fallback

  it.each(DEPENDENCY_TYPES.map((d) => [d.value, d.label]))(
    '%s reads in Vietnamese',
    (value, en) => {
      expect(dependencyLabel(value, t)).not.toBe(en)
    }
  )
})
