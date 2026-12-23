import { describe, expect, it } from 'vitest'
import type { AssetSelectionDocument } from '@/features/assets/lib/asset-selection'
import type { ScanConfig } from '@/lib/api/scan-types'
import { DEFAULT_NEW_SCAN, type NewScanFormData } from '../../types'
import {
  formDataToCreateRequest,
  formDataToUpdateRequest,
  scanConfigToFormData,
  targetsError,
} from '../scan-form'

const rule: AssetSelectionDocument = {
  v: 1,
  filter: { field: 'tag', op: 'in', value: ['env:prod'] },
}
const form = (selection: AssetSelectionDocument | null): NewScanFormData => ({
  ...DEFAULT_NEW_SCAN,
  name: 'n',
  scannerName: 'nuclei',
  targets: { ...DEFAULT_NEW_SCAN.targets, selection },
})
const config = (asset_selection?: AssetSelectionDocument) =>
  ({
    id: 's',
    name: 'n',
    scan_type: 'single',
    scanner_name: 'nuclei',
    schedule_type: 'manual',
    targets: [],
    asset_selection,
  }) as unknown as ScanConfig

describe('a scan form with a rule', () => {
  it('needs no other target and sends the rule, not its matches', () => {
    expect(targetsError(form(null))).not.toBeNull()
    expect(targetsError(form(rule))).toBeNull()
    const req = formDataToCreateRequest(form(rule))
    expect(req.asset_selection).toEqual(rule)
    expect(req.targets).toBeUndefined()
    expect(formDataToCreateRequest(form(null))).not.toHaveProperty('asset_selection')
  })

  it('sends the rule on an edit only when it changed, and null to remove it', () => {
    const stored = config(rule)
    const loaded = scanConfigToFormData(stored)
    expect(loaded.targets.selection).toEqual(rule)
    const opts = { canSetZone: false }
    expect(formDataToUpdateRequest(loaded, stored, opts)).not.toHaveProperty('asset_selection')
    const edited = (selection: AssetSelectionDocument | null) =>
      formDataToUpdateRequest(
        { ...loaded, targets: { ...loaded.targets, selection } },
        stored,
        opts
      )
    expect(edited(null).asset_selection).toBeNull()
    const other: AssetSelectionDocument = {
      v: 1,
      filter: { field: 'type', op: 'in', value: ['domain'] },
    }
    expect(edited(other).asset_selection).toEqual(other)
    const plain = config()
    expect(formDataToUpdateRequest(scanConfigToFormData(plain), plain, opts)).not.toHaveProperty(
      'asset_selection'
    )
  })
})
