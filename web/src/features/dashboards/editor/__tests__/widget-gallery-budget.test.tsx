import { beforeEach, describe, expect, it, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import type { CatalogMetric } from '../../api/widget-spec'
import { WidgetGallery } from '../widget-gallery'
import {
  clearPreviewCache,
  getCachedPreview,
  PREVIEW_TTL_MS,
  setCachedPreview,
} from '../preview-cache'

const preview = vi.hoisted(() => vi.fn())
vi.mock('../../api/widget-data', () => ({ previewWidget: preview }))
const metrics = [1, 2].map(
  (i) =>
    ({
      id: `m.x${i}`,
      group: 'remediation',
      filters: [],
      group_bys: [],
      max_group_by: 0,
      default_group_by: [],
      default_filter: {},
      polarity: 'neutral',
      timed: false,
      flow: false,
      shapes: { '0': { shape: 'scalar', vizzes: ['stat'] } },
    }) as CatalogMetric
)
vi.mock('../../api/widget-spec', async (orig) => ({
  ...(await orig<typeof import('../../api/widget-spec')>()),
  useWidgetCatalog: () => ({
    data: {
      spec_version: 2,
      metrics,
      dimensions: {},
      time_ranges: [],
      time_buckets: [],
      comparisons: [],
      target_ops: [],
    },
    isLoading: false,
  }),
}))

const ready = {
  id: 'x',
  index: 0,
  widget_type: 'metric',
  state: 'ready',
  shape: 'scalar',
  scalar: { value: 1 },
}

function gallery(open: boolean) {
  return (
    <WidgetGallery
      open={open}
      onOpenChange={() => {}}
      taken={new Set()}
      onAddMetric={() => {}}
      onAddNote={() => {}}
    />
  )
}

describe('widget gallery preview budget', () => {
  beforeEach(() => {
    clearPreviewCache()
    preview.mockReset()
  })

  it('reopening the gallery costs no preview request for a figure already loaded', async () => {
    preview.mockResolvedValue(ready)
    const first = render(gallery(true))
    await waitFor(() => expect(preview).toHaveBeenCalledTimes(2))
    first.unmount()
    render(gallery(true))
    await waitFor(() => expect(screen.getAllByTestId(/^gallery-card-/)).toHaveLength(2))
    expect(preview).toHaveBeenCalledTimes(2)
  })

  it('a refused preview (429) waits and asks again instead of showing a blank', async () => {
    const refused = Object.assign(new Error('rate limited'), { statusCode: 429 })
    preview.mockRejectedValueOnce(refused).mockResolvedValue(ready)
    render(gallery(true))
    await waitFor(() =>
      expect(screen.getAllByText('Preview in a few seconds.').length).toBeGreaterThan(0)
    )
    await waitFor(() => expect(preview.mock.calls.length).toBeGreaterThanOrEqual(3), {
      timeout: 6000,
    })
    expect(screen.queryByText('No preview right now. You can still add it.')).toBeNull()
  }, 10_000)

  it('a cached preview expires after its time to live', () => {
    setCachedPreview('a', ready as never, 1_000)
    expect(getCachedPreview('a', 1_000 + PREVIEW_TTL_MS - 1)).toBeDefined()
    expect(getCachedPreview('a', 1_000 + PREVIEW_TTL_MS + 1)).toBeUndefined()
  })
})
