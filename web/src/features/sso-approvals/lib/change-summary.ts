import { identityProviderLabel } from '@/lib/identity-provider-label'
import { hasServerText, serverText, type ServerMessage, type Translate } from '@/lib/server-text'
import type { SSOChange } from '../api/use-sso-changes'

type Payload = Record<string, unknown>

const isText = (v: unknown): v is string => typeof v === 'string' && v !== ''
const isFlag = (v: unknown): v is boolean => typeof v === 'boolean'
const isSet = (v: unknown) => v !== undefined && v !== null
const onOff = (v: boolean): ServerMessage => ({ code: v ? 'sso.on' : 'sso.off' })

/** The fields a change of a provider may carry, in the order they are named. */
const UPDATE_FIELDS: Record<string, string> = {
  display_name: 'display_name',
  client_id: 'client_id',
  client_secret_changed: 'client_secret',
  client_secret_expires_on: 'client_secret_expires_on',
  issuer_url: 'issuer_url',
  tenant_identifier: 'tenant_identifier',
  scopes: 'scopes',
  allowed_domains: 'allowed_domains',
  auto_provision: 'auto_provision',
  default_role: 'default_role',
  is_active: 'active',
}
/** Sent with the fields above and not a change of its own. */
const UPDATE_CONTEXT = ['directory_domain', 'target_provider', 'target_name']

/** The providers an organization can connect; the server names the others. */
const PROVIDERS = ['entra_id', 'okta', 'google_workspace']

function providerNoun(provider: unknown): ServerMessage | undefined {
  if (!isText(provider) || !PROVIDERS.includes(provider)) return undefined
  return { code: 'sso.idp_noun', params: { label: identityProviderLabel(provider) } }
}

function samlConfig(change: SSOChange, p: Payload): ServerMessage | undefined {
  if (!isText(p.idp_entity_id) || !isFlag(p.auto_provision) || !isFlag(p.enabled)) return undefined
  const sha = change.certificate_sha256
  const params: Payload = {
    entity: p.idp_entity_id,
    sign_in_url: isText(p.idp_sso_url) ? p.idp_sso_url : '',
    fingerprint: sha ? `${sha.slice(0, 16)}...` : { code: 'sso.fingerprint_none' },
    auto_provision: onOff(p.auto_provision),
  }
  if (p.enabled_unchanged === true)
    return { code: `sso.change.saml_config_${p.enabled ? 'same' : 'off'}`, params }
  return { code: 'sso.change.saml_config', params: { ...params, enabled: onOff(p.enabled) } }
}

function newProvider(p: Payload): ServerMessage | undefined {
  const provider = providerNoun(p.provider)
  if (!provider || !isText(p.client_id) || !isFlag(p.auto_provision)) return undefined
  return {
    code: 'sso.change.idp_create',
    params: {
      provider,
      name: isText(p.display_name) ? p.display_name : '',
      client_id: p.client_id,
      auto_provision: onOff(p.auto_provision),
    },
  }
}

function changedProvider(t: Translate, p: Payload): ServerMessage | undefined {
  if (!isFlag(p.client_secret_changed)) return undefined
  // A field this page has no name for must not be left out of what an owner approves.
  if (Object.keys(p).some((k) => !(k in UPDATE_FIELDS) && !UPDATE_CONTEXT.includes(k)))
    return undefined
  const fields = Object.keys(UPDATE_FIELDS).filter((k) =>
    k === 'client_secret_changed' ? p[k] === true : isSet(p[k])
  )
  const names = fields.length > 0 ? fields.map((k) => UPDATE_FIELDS[k]) : ['none']
  let target: ServerMessage = { code: 'sso.change.target_generic' }
  if (isText(p.target_name)) {
    const provider = providerNoun(p.target_provider)
    if (!provider) return undefined
    target = { code: 'sso.change.target', params: { provider, name: p.target_name } }
  }
  return {
    code: 'sso.change.idp_update',
    params: { target, lines: names.map((n) => t(`serverText.sso.field.${n}`)).join(', ') },
  }
}

function newPeople(p: Payload): ServerMessage | undefined {
  if (!isText(p.domain) || !isFlag(p.jit_enabled)) return undefined
  if (!p.jit_enabled) return { code: 'sso.change.domain_jit_off', params: { domain: p.domain } }
  return {
    code: 'sso.change.domain_jit_on',
    params: {
      domain: p.domain,
      role: isText(p.jit_role) ? p.jit_role : { code: 'sso.default_role' },
    },
  }
}

function messageOfChange(t: Translate, change: SSOChange): ServerMessage | undefined {
  const p = change.payload ?? {}
  switch (change.kind) {
    case 'saml_config':
      return samlConfig(change, p)
    case 'idp_create':
      return newProvider(p)
    case 'idp_update':
      return changedProvider(t, p)
    case 'domain_jit':
      return newPeople(p)
    default:
      return undefined
  }
}

/**
 * What a sign-in change does, in the reader's language, from its kind and what it
 * proposes: the wording of the notice the owners get. The server's English sentence
 * when this page does not know the kind, the provider or a field.
 */
export function changeSummary(t: Translate, locale: string, change: SSOChange): string {
  const message = messageOfChange(t, change)
  if (!hasServerText(t, locale, message)) return change.summary
  const text = serverText(t, locale, message, change.summary)
  return text.charAt(0).toLocaleUpperCase(locale) + text.slice(1)
}
