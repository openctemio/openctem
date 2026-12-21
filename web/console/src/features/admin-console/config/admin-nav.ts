import {
  ArrowUpCircle,
  BellRing,
  Bot,
  BrainCircuit,
  ShieldQuestion,
  Building2,
  Activity,
  Fingerprint,
  Gauge,
  History,
  Inbox,
  MonitorSmartphone,
  KeyRound,
  LayoutDashboard,
  Library,
  LifeBuoy,
  Mail,
  Network,
  Megaphone,
  Radar,
  Scale,
  Server,
  Package,
  ShieldCheck,
  Cloud,
  SlidersHorizontal,
  UserCheck,
  UserCog,
  UserPlus,
  UserSearch,
  Waypoints,
  type LucideIcon,
} from 'lucide-react'
import { extension } from '@extension/console'

import { assertCompatible, mergeConsoleNav } from '@/lib/extension/merge'
import { isGrantOn } from '@/lib/extension/grants'

export interface AdminNavItem {
  /** English label; also the i18n fallback. */
  title: string
  /** Dictionary key for the label. */
  i18nKey: string
  url: string
  icon: LucideIcon
  /** Platform permission needed to see the item (RFC-134); omitted = any admin. */
  permission?: string
  /** Extra words the command palette matches (synonyms). */
  keywords?: string[]
  /**
   * Reached from elsewhere in the shell (the personal security keys sit with
   * the signed-in administrator in the sidebar footer): left out of the
   * sidebar sections but kept in the command palette.
   */
  hideInSidebar?: boolean
}

export interface AdminNavSection {
  /** Section label; omitted for the top group. */
  title?: string
  i18nKey?: string
  /**
   * `settings`: the section belongs to the settings rail. The main sidebar
   * shows one Settings entry for all of them; on any of their pages the
   * sidebar shows the rail instead, with a way back to the console.
   */
  rail?: 'settings'
  items: AdminNavItem[]
}

/**
 * Console navigation (RFC-022). The main sidebar: Overview, then four groups
 * by what an operator is doing: Customers (organizations, people and what
 * they are told), Sensors and scanning (what the platform runs and ships),
 * Security and audit (what administrators did, who they are, what may
 * connect), Monitoring (is the installation healthy and current), then one
 * Settings entry. Instance-wide settings sit in the settings rail, grouped
 * by subject. Only pages that exist are listed: add an item together with
 * its page, never ahead of it. The command palette indexes every item.
 */
const coreAdminNav: AdminNavSection[] = [
  {
    items: [
      {
        title: 'Overview',
        i18nKey: 'admin.nav.overview',
        url: '/',
        icon: LayoutDashboard,
        keywords: ['home', 'attention', 'dashboard'],
      },
    ],
  },
  {
    title: 'Customers',
    i18nKey: 'admin.nav.group.customers',
    items: [
      {
        title: 'Organizations',
        i18nKey: 'admin.nav.organizations',
        url: '/organizations',
        icon: Building2,
        keywords: ['tenants', 'teams', 'customers'],
      },
      {
        title: 'Users',
        i18nKey: 'admin.nav.users',
        url: '/users',
        icon: UserSearch,
        // Finding people by email is personal data: not for read-only.
        permission: 'platform.users.read',
        keywords: ['accounts', 'people', 'locked', 'sessions', 'support'],
      },
      {
        title: 'Access requests',
        i18nKey: 'admin.nav.access-requests',
        url: '/requests',
        icon: Inbox,
        keywords: ['requests', 'sign-up', 'approve', 'inbox', 'pending'],
      },
      {
        title: 'Sign-ups',
        i18nKey: 'admin.nav.signups',
        url: '/requests/sign-ups',
        icon: UserPlus,
        keywords: ['sign-up', 'signups', 'registrations', 'burst', 'abuse', 'alerts'],
      },
      {
        title: 'Support access',
        i18nKey: 'admin.nav.supportAccess',
        url: '/support',
        icon: LifeBuoy,
        permission: 'platform.support.access',
        keywords: ['support', 'grant', 'case', 'help', 'troubleshoot', 'read-only'],
      },
      {
        title: 'Announcements',
        i18nKey: 'admin.nav.announcements',
        url: '/system/announcements',
        icon: Megaphone,
        keywords: ['maintenance', 'banner', 'notice', 'downtime'],
      },
    ],
  },
  {
    title: 'Sensors and scanning',
    i18nKey: 'admin.nav.group.scanning',
    items: [
      {
        title: 'Platform sensors',
        i18nKey: 'admin.nav.platformSensors',
        url: '/sensors',
        icon: Server,
        permission: 'platform.sensors.read',
        keywords: [
          'sensors',
          'connect',
          'enroll',
          'pair',
          'token',
          'fleet',
          'pause',
          'retire',
          'zones',
          'relay',
          'bundled',
        ],
      },
      {
        title: 'Target mappings',
        i18nKey: 'admin.nav.targetMappings',
        url: '/scanning/target-mappings',
        icon: Waypoints,
        keywords: ['asset types', 'scanner'],
      },
      {
        title: 'Content packs',
        i18nKey: 'admin.nav.contentPacks',
        url: '/system/content-packs',
        icon: Package,
        keywords: ['templates', 'nuclei', 'semgrep', 'wordlists', 'channels', 'signing'],
      },
      {
        title: 'Content catalog',
        i18nKey: 'admin.nav.contentCatalog',
        url: '/scanning/content-catalog',
        icon: Library,
        keywords: [
          'catalog',
          'packages',
          'bundle',
          'import',
          'revoke',
          'rules',
          'sensors',
          'signed',
        ],
      },
      {
        title: 'Threat intelligence',
        i18nKey: 'admin.nav.threatIntel',
        url: '/system/threat-intel',
        icon: Radar,
        keywords: ['epss', 'kev', 'feeds', 'sync'],
      },
    ],
  },
  {
    title: 'Security and audit',
    i18nKey: 'admin.nav.group.security',
    items: [
      {
        title: 'Admin activity',
        i18nKey: 'admin.nav.activity',
        url: '/security/activity',
        icon: History,
        keywords: ['audit', 'logs', 'system logs', 'history'],
      },
      {
        title: 'Approvals',
        i18nKey: 'admin.nav.approvals',
        url: '/security/approvals',
        icon: UserCheck,
        permission: 'platform.approvals.read',
        keywords: ['four-eyes', 'second approval', 'approve', 'dual control'],
      },
      {
        title: 'Administrators',
        i18nKey: 'admin.nav.administrators',
        url: '/security/administrators',
        icon: UserCog,
        permission: 'platform.admins.read',
        keywords: ['admins', 'break-glass', 'roster'],
      },
      {
        title: 'Sessions',
        i18nKey: 'admin.nav.sessions',
        url: '/security/sessions',
        icon: MonitorSmartphone,
        permission: 'platform.admins.read',
        keywords: ['signed in', 'console sessions', 'sign out', 'devices'],
      },
      {
        title: 'Roles',
        i18nKey: 'admin.nav.roles',
        url: '/security/roles',
        icon: UserCog,
        permission: 'platform.roles.read',
        keywords: [
          'platform roles',
          'permissions',
          'rbac',
          'support',
          'operator',
          'auditor',
          'billing',
        ],
      },
      {
        title: 'AI applications',
        i18nKey: 'admin.nav.aiApplications',
        url: '/system/ai-applications',
        icon: Bot,
        keywords: ['mcp', 'oauth', 'clients', 'connected apps'],
      },
      {
        title: 'My security keys',
        i18nKey: 'admin.nav.securityKeys',
        url: '/security/keys',
        icon: Fingerprint,
        hideInSidebar: true,
        keywords: ['passkey', 'webauthn', 'fido2', 'two-factor', 'recovery codes', 'mfa'],
      },
    ],
  },
  {
    title: 'Monitoring',
    i18nKey: 'admin.nav.group.monitoring',
    items: [
      {
        title: 'Health',
        i18nKey: 'admin.nav.health',
        url: '/health',
        icon: Activity,
        keywords: [
          'status',
          'database',
          'redis',
          'queues',
          'version',
          'migrations',
          'jobs',
          'system',
          'operations',
          'disk',
          'storage',
          'backup',
          'certificate',
          'expiry',
          'free space',
        ],
      },
      {
        title: 'Software updates',
        i18nKey: 'admin.nav.softwareUpdates',
        url: '/system/software-updates',
        icon: ArrowUpCircle,
        keywords: ['version', 'upgrade', 'release', 'security advisory', 'update check'],
      },
    ],
  },
  {
    title: 'General',
    i18nKey: 'admin.nav.settings.general',
    rail: 'settings',
    items: [
      {
        title: 'Configuration',
        i18nKey: 'admin.nav.configuration',
        url: '/system/configuration',
        icon: SlidersHorizontal,
        keywords: ['settings', 'environment', 'restart', 'secrets', 'source', 'env'],
      },
      {
        title: 'Keys and trust',
        i18nKey: 'admin.nav.keysAndTrust',
        url: '/system/keys-and-trust',
        icon: KeyRound,
        permission: 'platform.settings.read',
        keywords: [
          'keys',
          'certificates',
          'signing',
          'encryption key',
          'certificate authority',
          'ca',
          'expiry',
          'fingerprint',
          'trust',
          'saml',
        ],
      },
      {
        title: 'Private networks',
        i18nKey: 'admin.nav.privateNetworks',
        url: '/system/private-networks',
        icon: Network,
        keywords: [
          'private',
          'network',
          'cidr',
          'egress',
          'gitlab',
          'internal',
          'ssrf',
          'rfc 1918',
        ],
      },
      {
        title: 'Outbound connections',
        i18nKey: 'admin.nav.outboundConnections',
        url: '/system/outbound-connections',
        icon: Network,
        keywords: ['proxy', 'outbound', 'egress', 'https_proxy', 'firewall', 'internet', 'ca'],
      },
      {
        title: 'Legal',
        i18nKey: 'admin.nav.legal',
        url: '/system/legal',
        icon: Scale,
        keywords: ['terms', 'privacy', 'security.txt', 'contact', 'policy'],
      },
    ],
  },
  {
    title: 'Sign-in and sign-up',
    i18nKey: 'admin.nav.settings.signIn',
    rail: 'settings',
    items: [
      {
        title: 'Sign-up',
        i18nKey: 'admin.nav.signUp',
        url: '/system/sign-up',
        icon: UserPlus,
        keywords: ['registration', 'self-service', 'policy'],
      },
      {
        title: 'Social login',
        i18nKey: 'admin.nav.socialLogin',
        url: '/system/social-login',
        icon: KeyRound,
        keywords: ['google', 'github', 'microsoft', 'oauth', 'sign-in', 'sso'],
      },
      {
        title: 'CAPTCHA',
        i18nKey: 'admin.nav.captcha',
        url: '/system/captcha',
        icon: ShieldQuestion,
        keywords: ['turnstile', 'bots', 'abuse', 'sign-up', 'brute force'],
      },
      {
        title: 'Admin sign-in',
        i18nKey: 'admin.nav.adminSignIn',
        url: '/system/admin-sign-in',
        icon: KeyRound,
        permission: 'platform.identity.manage',
        keywords: ['identity provider', 'idp', 'sso', 'oidc'],
      },
    ],
  },
  {
    title: 'Organizations',
    i18nKey: 'admin.nav.settings.organizations',
    rail: 'settings',
    items: [
      {
        title: 'Limits',
        i18nKey: 'admin.nav.limits',
        url: '/system/limits',
        icon: Gauge,
        keywords: ['limits', 'quotas', 'self-service', 'seats'],
      },
      {
        title: 'Two-factor',
        i18nKey: 'admin.nav.twoFactor',
        url: '/system/two-factor',
        icon: ShieldCheck,
        keywords: ['mfa', '2fa', 'two-factor', 'floor', 'totp', 'organizations'],
      },
      {
        title: 'Leaked credentials',
        i18nKey: 'admin.nav.leakedCredentials',
        url: '/system/leaked-credentials',
        icon: KeyRound,
        keywords: ['credentials', 'leak', 'breach', 'password', 'secret', 'store', 'privacy'],
      },
    ],
  },
  {
    title: 'Scanning',
    i18nKey: 'admin.nav.settings.scanning',
    rail: 'settings',
    items: [
      {
        title: 'Scan approval',
        i18nKey: 'admin.nav.scanApproval',
        url: '/system/scan-approval',
        icon: ShieldCheck,
        keywords: ['scan', 'approval', 'governance', 'second approver', 'policy', 'scope'],
      },
      {
        title: 'Scan identification',
        i18nKey: 'admin.nav.scanIdentification',
        url: '/system/scan-identification',
        icon: Fingerprint,
        keywords: ['user-agent', 'header', 'waf', 'marker', 'identify', 'enforced'],
      },
      {
        title: 'Platform scanning',
        i18nKey: 'admin.nav.platformScanning',
        url: '/scanning/platform',
        icon: Cloud,
        keywords: [
          'verified domain',
          'proof',
          'ownership',
          'abuse',
          'scope',
          'shared sensors',
          'queue',
          'jobs',
          'regions',
          'egress',
          'anomaly',
        ],
      },
    ],
  },
  {
    title: 'Notifications',
    i18nKey: 'admin.nav.settings.notifications',
    rail: 'settings',
    items: [
      {
        title: 'Email',
        i18nKey: 'admin.nav.email',
        url: '/system/email',
        icon: Mail,
        keywords: ['smtp', 'mail', 'invitations', 'notifications', 'sender'],
      },
      {
        title: 'Alerts',
        i18nKey: 'admin.nav.alerts',
        url: '/system/alerts',
        icon: BellRing,
        keywords: ['webhook', 'paging', 'chat', 'notifications', 'monitoring'],
      },
    ],
  },
  {
    title: 'AI',
    i18nKey: 'admin.nav.settings.ai',
    rail: 'settings',
    items: [
      {
        title: 'AI provider',
        i18nKey: 'admin.nav.aiProvider',
        url: '/system/ai-provider',
        icon: BrainCircuit,
        keywords: ['ai', 'llm', 'triage', 'api key', 'model'],
      },
    ],
  },
]

assertCompatible('extension @extension/console', extension.apiVersion)

/** The core rows plus the rows the build's extension adds (none by default). */
export const adminNav: AdminNavSection[] = mergeConsoleNav(
  coreAdminNav,
  extension.navItems,
  isGrantOn
)
