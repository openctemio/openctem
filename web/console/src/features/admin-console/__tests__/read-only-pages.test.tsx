/**
 * A page or card a session may not change offers the elevation when the
 * administrator's own roles include it, and never names "a super admin".
 */
import { describe, expect, it, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { ComponentType } from 'react'

const admin = vi.hoisted(() => ({
  id: '1',
  email: 'a@example.com',
  name: 'A',
  role: 'readonly',
  max_role: 'super_admin',
}))
vi.mock('../components/admin-console-shell', () => ({
  useAdmin: () => admin,
  useAdminOrNull: () => admin,
}))

const loaded = vi.hoisted(() => (data: unknown) => () => ({
  data,
  error: undefined,
  isLoading: false,
  mutate: () => undefined,
}))
vi.mock('../api/use-platform-settings', () => ({
  usePlatformAI: loaded({}),
  useAlertDestinations: loaded({ reached: true, destinations: [] }),
  useAlertWebhook: loaded({}),
  useCaptchaSettings: loaded({}),
  useEmailRelay: loaded({}),
  useLeakedSecretStorage: loaded({}),
  useSocialLoginSettings: loaded({}),
  useMFAFloor: loaded({}),
  useRegionSettings: loaded({ region: '', settable: true }),
}))
vi.mock('../api/use-email-settings', () => ({ useEmailSettings: loaded({}) }))
vi.mock('../api/use-legal-settings', () => ({ useLegalSettings: loaded({}) }))
vi.mock('@/hooks/use-settings-anchor-highlight', () => ({
  useSettingsAnchorHighlight: () => undefined,
}))
vi.mock('../components/platform-ai-form', () => ({ PlatformAIForm: () => null }))
vi.mock('../components/alert-destinations-list', () => ({ AlertDestinationsList: () => null }))
vi.mock('../components/alert-webhook-form', () => ({ AlertWebhookForm: () => null }))
vi.mock('../components/captcha-settings-form', () => ({ CaptchaSettingsForm: () => null }))
vi.mock('../components/email-relay-form', () => ({ EmailRelayForm: () => null }))
vi.mock('../components/email-settings-form', () => ({ EmailSettingsForm: () => null }))
vi.mock('../components/leaked-clear-fields-section', () => ({
  LeakedClearFieldsSection: () => null,
}))
vi.mock('../components/leaked-secret-storage-form', () => ({
  LeakedSecretStorageForm: () => null,
}))
vi.mock('../components/legal-settings-form', () => ({ LegalSettingsForm: () => null }))
vi.mock('../components/scan-identification-card', () => ({ ScanIdentificationCard: () => null }))
vi.mock('../components/social-login-settings-form', () => ({
  SocialLoginSettingsForm: () => null,
}))
vi.mock('../components/mfa-floor-form', () => ({ MFAFloorForm: () => null }))

import { ElevationRequestContext } from '../components/elevation-request'
import { DeploymentRegionCard } from '../components/deployment-region-card'
import { SignupAlertsForm } from '../components/signup-alerts-form'
import { SignupPolicyForm } from '../components/signup-policy-form'

const PAGES: Record<string, () => Promise<{ default: ComponentType }>> = {
  'ai-provider': () => import('../../../app/(console)/system/ai-provider/page'),
  alerts: () => import('../../../app/(console)/system/alerts/page'),
  captcha: () => import('../../../app/(console)/system/captcha/page'),
  email: () => import('../../../app/(console)/system/email/page'),
  'leaked-credentials': () => import('../../../app/(console)/system/leaked-credentials/page'),
  legal: () => import('../../../app/(console)/system/legal/page'),
  'scan-identification': () => import('../../../app/(console)/system/scan-identification/page'),
  'social-login': () => import('../../../app/(console)/system/social-login/page'),
  'two-factor': () => import('../../../app/(console)/system/two-factor/page'),
}

function show(ui: React.ReactNode) {
  return render(
    <ElevationRequestContext.Provider value={() => undefined}>
      {ui}
    </ElevationRequestContext.Provider>
  )
}

function expectElevation() {
  expect(document.body.textContent).not.toMatch(/only a (super admin|platform owner)/i)
  expect(screen.getByRole('button', { name: 'Elevate' })).toBeInTheDocument()
}

describe('read-only console pages', () => {
  it.each(Object.keys(PAGES))('system/%s offers the elevation', async (name) => {
    const { default: Page } = await PAGES[name]()
    show(<Page />)
    expectElevation()
  })

  it('the deployment region card offers the elevation', () => {
    show(<DeploymentRegionCard canEdit={false} />)
    expectElevation()
  })

  it('the sign-up alerts form offers the elevation', () => {
    show(
      <SignupAlertsForm
        thresholds={{ ignored_domains: [] } as never}
        canEdit={false}
        onSave={async () => undefined}
      />
    )
    expectElevation()
  })

  it('the sign-up policy form offers the elevation', () => {
    show(<SignupPolicyForm policy={{} as never} canEdit={false} onSaved={() => undefined} />)
    expectElevation()
  })
})
