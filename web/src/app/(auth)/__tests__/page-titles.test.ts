import { describe, expect, it, vi } from 'vitest'

const locale = vi.hoisted(() => ({ value: 'vi' }))
vi.mock('next/headers', () => ({
  headers: async () => new Headers({ 'x-locale': locale.value }),
}))
vi.mock('@/context/tenant-provider', () => ({ TenantProvider: () => null }))
vi.mock('@/components/step-up-dialog', () => ({ StepUpDialogHost: () => null }))
vi.mock('@/features/mcp-oauth/components/consent-view', () => ({ ConsentView: () => null }))
vi.mock('@/features/mcp-oauth/components/confirm-view', () => ({ ConfirmView: () => null }))
vi.mock('@/features/mcp-oauth/components/device-code-view', () => ({ DeviceCodeView: () => null }))

const pages = [
  ['../oauth/consent/page', 'Kết nối ứng dụng', 'Connect an application'],
  ['../oauth/device/page', 'Kết nối cửa sổ dòng lệnh', 'Connect a terminal'],
  ['../mcp/confirm/[id]/page', 'Xác nhận thay đổi', 'Confirm a change'],
] as const

describe('sign-in era page titles', () => {
  it.each(pages)('%s has a Vietnamese tab title', async (path, vi_) => {
    locale.value = 'vi'
    const mod = await import(/* @vite-ignore */ path)
    expect((await mod.generateMetadata()).title).toBe(vi_)
  })
  it.each(pages)('%s keeps the English title', async (path, _vi, en) => {
    locale.value = 'en'
    const mod = await import(/* @vite-ignore */ path)
    expect((await mod.generateMetadata()).title).toBe(en)
  })
})
