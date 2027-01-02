/** Words for four-eyes approval actions and targets (Security > Approvals). */

/** Security > Approvals. */
export const APPROVALS_PATH = '/security/approvals'

type Translate = (key: string, fallback: string, vars?: Record<string, string | number>) => string

const ACTION_FALLBACK: Record<string, string> = {
  'admin.grant_super_admin': 'Make a platform owner',
  'admin.revoke_super_admin': 'Remove a platform owner',
  'admin.promote_super_admin': 'Make an existing account a platform owner',
  'console_mfa.disable': 'Stop requiring security keys',
  'platform_idp.remove': "Remove or relax the administrators' identity provider",
  'platform_email.relay': 'Change the mail server platform email is sent through',
  'platform_ai.destination':
    'Change where platform AI sends data (provider, server address or API key)',
  'platform_idp.change':
    "Change the administrators' identity provider or the second factor it is trusted for",
  'admin.reset_credentials': "Reset another administrator's console second factor",
  'signup.open': 'Open sign-up',
  'audit_chain.rebaseline': "Re-sign an organization's audit chain",
  'organization.purge': 'Delete an organization now',
  'organization.recover_owner': 'Restore an owner within 7 days of blocking one',
  'user.reset_mfa': "Reset a user's two-factor authentication",
  'private_networks.open': 'Open private network ranges to every organization',
  'platform_role.assign': 'Give an administrator a platform role',
  'second_approval.off': 'Turn off the second approval',
  'tenable_connector.designate': 'Choose the organization "This platform" serves for Tenable.sc',
  'scope_names.exception': 'Let an organization scan a government or military name',
  'scope_names.government_rule_off': 'Turn off the government and military name block',
}

/** Acts that need a second owner only while the optional setting is on. */
export const OPTIONAL_APPROVAL_ACTIONS: readonly string[] = [
  'private_networks.open',
  'platform_role.assign',
  'tenable_connector.designate',
]

/** Turning that setting off: protected whenever it is on, not listed apart. */
const SETTING_ACTION = 'second_approval.off'

/** Every act that always needs a second owner, in the order the page lists them. */
export const APPROVAL_ACTIONS: readonly string[] = Object.keys(ACTION_FALLBACK).filter(
  (a) => a !== SETTING_ACTION && !OPTIONAL_APPROVAL_ACTIONS.includes(a)
)

/** The protected action in words. */
export function approvalActionLabel(action: string, t: Translate): string {
  const fallback = ACTION_FALLBACK[action]
  return fallback ? t(`admin.approvals.action.${action}`, fallback) : action
}

const IDP_TARGETS: Record<string, string> = {
  remove: 'Remove the identity provider',
  disable: 'Switch the identity provider off',
  require_idp_off: 'Stop requiring the identity provider',
}

const SIGNUP_MODES: Record<string, string> = {
  admin_only: 'only administrators create organizations',
  self_service: 'anyone may create an organization',
}

const SIGNUP_ACCOUNTS: Record<string, string> = {
  closed: 'no public accounts',
  domain: 'accounts on verified domains',
  open: 'anyone may create an account',
}

/** The exact target in words; the label comes from the server. */
export function approvalTargetLabel(
  a: { target: string; target_label?: string; action?: string },
  t: Translate
): string {
  const { target } = a
  if (a.target_label) return a.target_label
  if (a.action === 'scope_names.government_rule_off') {
    return t(
      'admin.approvals.target.governmentRuleOff',
      'Government and military names no longer blocked'
    )
  }
  const exception = scopeNameExceptionLabel(target, t)
  if (exception) return exception
  const networks = privateNetworksLabel(target, t)
  if (networks) return networks
  if (a.action === 'second_approval.off') {
    return t('admin.approvals.target.secondApprovalOff', 'Private networks and platform roles')
  }
  if (target.startsWith('email:')) return target.slice('email:'.length)
  if (target === 'off') return t('admin.approvals.target.off', 'Security keys no longer required')
  if (IDP_TARGETS[target]) return t(`admin.approvals.target.${target}`, IDP_TARGETS[target])
  const aiDestination = platformAIDestinationLabel(target, t)
  if (aiDestination) return aiDestination
  const idpChange = platformIdPChangeLabel(target, t)
  if (idpChange) return idpChange
  const signup = /^mode=([a-z_]+);accounts=([a-z_]+)$/.exec(target)
  if (signup) {
    const mode = SIGNUP_MODES[signup[1]]
    const accounts = SIGNUP_ACCOUNTS[signup[2]]
    return t('admin.approvals.target.signup', '{mode}; {accounts}', {
      mode: mode ? t(`admin.approvals.signupMode.${signup[1]}`, mode) : signup[1],
      accounts: accounts ? t(`admin.approvals.signupAccounts.${signup[2]}`, accounts) : signup[2],
    })
  }
  return target
}

/** A private_networks.open target: the ranges it opens (the server labels the readable one). */
function privateNetworksLabel(target: string, t: Translate): string | null {
  if (/^sha256:[0-9a-f]{64}$/.test(target)) return null
  if (!target.startsWith('{"open":')) return null
  try {
    const c = JSON.parse(target) as { open?: string[] }
    return t('admin.approvals.target.privateNetworks', 'Ranges: {ranges}', {
      ranges: (c.open ?? []).join(', '),
    })
  } catch {
    return null
  }
}

/** A platform_idp.change target: the new issuer, client and trusted values. */
function platformIdPChangeLabel(target: string, t: Translate): string | null {
  if (/^sha256:[0-9a-f]{64}$/.test(target)) {
    return t(
      'admin.approvals.target.platformIdpChangeHash',
      'Identity provider configuration {hash} (described in the reason)',
      { hash: target.slice('sha256:'.length, 'sha256:'.length + 12) }
    )
  }
  if (!target.startsWith('{"issuer":')) return null
  try {
    const c = JSON.parse(target) as {
      issuer?: string
      client_id?: string
      trusted_acr?: string[]
      trusted_amr?: string[]
    }
    const none = t('admin.approvals.target.none', 'none')
    return t(
      'admin.approvals.target.platformIdpChange',
      'Issuer {issuer}, client {client}; trusted ACR: {acr}; trusted AMR: {amr}',
      {
        issuer: c.issuer ?? '',
        client: c.client_id ?? '',
        acr: c.trusted_acr?.length ? c.trusted_acr.join(', ') : none,
        amr: c.trusted_amr?.length ? c.trusted_amr.join(', ') : none,
      }
    )
  } catch {
    return null
  }
}

/** A platform_ai.destination target in its hash form (the server labels the readable one). */
function platformAIDestinationLabel(target: string, t: Translate): string | null {
  if (!target.startsWith('{"provider":')) return null
  try {
    const c = JSON.parse(target) as {
      provider?: string
      base_url?: string
      allow_private?: boolean
    }
    return t(
      'admin.approvals.target.platformAiDestination',
      'Provider {provider}, server {server}, private network {private}',
      {
        provider: c.provider ?? '',
        server: c.base_url || t('admin.approvals.target.none', 'none'),
        private: c.allow_private
          ? t('admin.approvals.target.allowed', 'allowed')
          : t('admin.approvals.target.notAllowed', 'not allowed'),
      }
    )
  } catch {
    return null
  }
}

/** A scope_names.exception target: the organization, name and expiry day. */
function scopeNameExceptionLabel(target: string, t: Translate): string | null {
  if (!target.startsWith('{"tenant":')) return null
  try {
    const c = JSON.parse(target) as {
      tenant?: string
      name?: string
      subdomains?: boolean
      expires?: string
    }
    return t(
      'admin.approvals.target.scopeNameException',
      '{name} for organization {organization} until {expires}',
      {
        name: c.subdomains ? `*.${c.name ?? ''}` : (c.name ?? ''),
        organization: c.tenant ?? '',
        expires: c.expires ?? '',
      }
    )
  } catch {
    return null
  }
}
