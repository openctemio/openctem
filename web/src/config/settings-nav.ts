/**
 * Settings navigation: the one source of truth for the settings rail, where
 * /settings lands (settingsHome) and the Settings section of the command
 * palette (⌘K).
 *
 * Routes under /settings (plus every item's own URL) render the
 * settings shell: the left sidebar swaps its content for this list, two levels
 * deep (group, then item), with a way back to the app. The main sidebar keeps a
 * single "Settings" link. The person's own account (profile,
 * security, preferences, organizations) is not here: it is the account area,
 * src/config/account-nav.ts, outside the organization shell.
 *
 * Nine groups, each the task a person comes with:
 * - You: the signed-in person here (role, leaving,
 *   notifications, activity, the AI apps they connected); no role needed;
 * - Organization: what the organization is, its modules and usage, and who
 *   approves decisions;
 * - AI: what the platform's AI may do, and AI apps from outside;
 * - People: members, teams, roles, service accounts, API keys and
 *   directory sync;
 * - Security: sign-in rules, security overview, audit log and
 *   support access;
 * - Findings and assets: how findings are handled, then Risk and threats
 *   (scoring, matching, alerts, licenses), then Assets;
 * - Scanning: what scans may do and when, and which need approval;
 * - Tools and sensors: the tools, their defaults and capabilities, sensor
 *   releases and proxies, then Detection content (the catalog and the rules,
 *   templates and wordlists drawn from it), then Freshness and keys;
 * - Integrations.
 * A long group is split by `section` sub-headings. URLs never move with the
 * grouping, so a regrouping needs no redirect. The rail opens one group at a
 * time (src/components/layout/settings-sidebar-nav.tsx).
 *
 * Rules (src/config/__tests__/settings-nav.test.ts):
 * - every url has a page; no page is a scaffold;
 * - `permission` / `module` equal what the route guard enforces for the url,
 *   and membership items (/settings/me) carry neither;
 * - a "Soon" badge if and only if the page is a ComingSoonPage;
 * - 2 to 10 items per group, or per section in a group with sections (a
 *   group's first section is untitled; items of a section are contiguous);
 *   titles in sentence case;
 * - every title, group, description and anchor has en and vi strings.
 *
 * Search (rail filter and ⌘K) matches titles, descriptions,
 * keywords and `anchors`: the settings inside a page, which link to
 * `<url>#<anchor id>` (src/config/settings-search.ts).
 */
import { KEY_CHECK_SHOWN } from './key-check'
import {
  Fingerprint,
  Radar,
  FileWarning,
  CircleUserRound,
  Building2,
  GitMerge,
  LifeBuoy,
  Activity,
  Bell,
  BookOpen,
  Bot,
  Boxes,
  Bug,
  Siren,
  Building,
  CalendarClock,
  Clock,
  Crosshair,
  DatabaseZap,
  FileBadge,
  GitCompareArrows,
  FileCode2,
  FileSpreadsheet,
  FileSliders,
  FolderKey,
  Gauge,
  GitBranch,
  History,
  Key,
  KeyRound,
  ListChecks,
  ScanSearch,
  Lock,
  LockKeyhole,
  MessageSquare,
  Package,
  Puzzle,
  Scale,
  ClipboardCheck,
  ServerCog,
  Shield,
  SlidersHorizontal,
  Sparkles,
  ShieldAlert,
  ShieldCheck,
  ShieldHalf,
  Waypoints,
  Timer,
  User,
  UserCog,
  Users,
  UserCheck,
  Wrench,
  Zap,
  type LucideIcon,
} from 'lucide-react'
import { Permission } from '@/lib/permissions/constants'
import { matchesAllWords } from './settings-search'
import { webExtension } from '@/lib/extension'
import { mergeSettingsGroups } from '@/lib/extension/merge'
import { isGrantOn } from '@/lib/extension/grants'

/**
 * One setting inside a page, so search finds the setting and not only its page.
 * The page renders an element with this `id`; the search result links to
 * `<url>#<id>`, and the settings shell scrolls to it and highlights it.
 * i18n key: `settings.anchor.<item id>.<anchor id>`.
 */
export interface SettingsNavAnchor {
  id: string
  /** English title, sentence case. */
  title: string
  /** Extra words search matches on. */
  keywords?: string[]
}

export interface SettingsNavItem {
  /** Stable id. i18n keys: `settings.item.<id>` (title), `settings.desc.<id>`. */
  id: string
  /** English title, sentence case. */
  title: string
  /**
   * The name in the folding menu, where the open group already gives the noun
   * ("Scope" under Scanning). i18n key: `settings.menu.<id>`. Everywhere else
   * the page is named by `title`.
   */
  menuTitle?: string
  /** One line: what this page configures. Searched and shown by the rail's search. */
  description: string
  url: string
  icon: LucideIcon
  /** Permission the route guard requires. Omitted only for the user's own pages. */
  permission?: string | string[]
  /** Tenant module the route guard requires. */
  module?: string
  /** Sub-module of `module` that must be enabled (integration categories). */
  subModuleKey?: string
  /** 'Soon' when the page is a ComingSoonPage. */
  badge?: 'Soon'
  /** Extra words the rail filter and ⌘K match on. */
  keywords?: string[]
  /**
   * Listed only while a limit or a module deny applies to the organization
   * (GET /organization/limits says applies). Nothing applies by default.
   */
  onlyWhenLimitsApply?: boolean
  /** Settings on the page that search can find and link to directly. */
  anchors?: SettingsNavAnchor[]
  /**
   * Sub-heading inside a long group (i18n key `settings.section.<id>`).
   * Omitted for the group's first, untitled section.
   */
  section?: string
}

export interface SettingsNavGroup {
  /** i18n key: `settings.group.<id>`. */
  id: string
  title: string
  /** The group's earlier name, which search still finds (`settings.groupFormer.<id>`). */
  formerTitle?: string
  /** Shown before the group's name, like a row of the main sidebar. */
  icon?: LucideIcon
  /** Neighbouring groups of one cluster stand together; a line starts the next. */
  cluster?: 'you' | 'organization' | 'work' | 'platform'
  items: SettingsNavItem[]
}

const coreSettingsNav: SettingsNavGroup[] = [
  {
    id: 'membership',
    title: 'You',
    formerTitle: 'You in this organization',
    icon: CircleUserRound,
    cluster: 'you',
    items: [
      {
        id: 'membership',
        title: 'Membership',
        menuTitle: 'Role',
        description: 'Your role in this organization, and leaving it.',
        url: '/settings/me',
        icon: User,
        keywords: ['role', 'leave', 'me', 'member since'],
      },
      {
        id: 'my-notifications',
        title: 'Notifications',
        description: 'Which notifications you receive, and how.',
        url: '/settings/me/notifications',
        icon: Bell,
        keywords: ['email', 'digest', 'alerts', 'mute'],
      },
      {
        id: 'activity',
        title: 'Activity',
        description: 'Your own recent sign-ins and actions.',
        url: '/settings/me/activity',
        icon: Activity,
        keywords: ['history', 'sign-ins'],
      },
      {
        id: 'connected-apps',
        title: 'My connected AI apps',
        menuTitle: 'AI apps',
        description: 'AI applications you let work with your data.',
        url: '/settings/me/connected-apps',
        icon: Bot,
        keywords: [
          'connected applications',
          'mcp',
          'oauth',
          'ai',
          'assistant',
          'claude',
          'disconnect',
        ],
      },
    ],
  },
  {
    id: 'organization',
    title: 'Organization',
    icon: Building2,
    cluster: 'organization',
    items: [
      {
        id: 'org-general',
        title: 'General',
        description: 'Organization name, logo, file storage, ownership and deletion.',
        url: '/settings/general',
        icon: Building,
        permission: Permission.TeamUpdate,
        keywords: [
          'tenant',
          'branding',
          'logo',
          'timezone',
          'storage',
          's3',
          'delete organization',
          'transfer ownership',
        ],
        anchors: [
          {
            id: 'org-profile',
            title: 'Organization name and URL',
            keywords: ['name', 'slug', 'logo', 'website'],
          },
          {
            id: 'org-timezone-setting',
            title: 'Organization time zone',
            keywords: ['timezone', 'time zone', 'quiet hours', 'digest hour', 'clock'],
          },
          {
            id: 'danger-zone',
            title: 'Transfer ownership or delete the organization',
            keywords: ['delete', 'owner', 'transfer'],
          },
        ],
      },
      {
        id: 'modules',
        title: 'Modules',
        description: 'Turn product modules on or off for this organization.',
        url: '/settings/modules',
        icon: Boxes,
        permission: Permission.TeamUpdate,
        keywords: ['features', 'enable', 'disable'],
      },
      {
        id: 'limits',
        title: 'Usage and limits',
        menuTitle: 'Limits',
        description: 'The limits that apply to this organization and what it uses.',
        url: '/settings/limits',
        icon: Gauge,
        permission: Permission.TeamUpdate,
        keywords: ['limits', 'quota', 'seats', 'usage'],
        onlyWhenLimitsApply: true,
      },
      {
        id: 'approvals',
        title: 'Approval rules',
        menuTitle: 'Approvals',
        description: 'Who decides false positives and accepted risks, and who is told.',
        url: '/settings/approvals',
        icon: ClipboardCheck,
        permission: Permission.SettingsRead,
        keywords: [
          'approval',
          'approvals',
          'approval policy',
          'finding approvals',
          'four-eyes',
          'false positive',
          'accepted risk',
          'risk acceptance',
          'backup contact',
          'second look',
        ],
        anchors: [
          {
            id: 'false-positives',
            title: 'False positives',
            keywords: ['four-eyes', 'false positive', 'second look', 'tier'],
          },
          {
            id: 'accepted-risks',
            title: 'Accepted risks',
            keywords: ['risk acceptance', 'longest acceptance', 'tier'],
          },
          {
            id: 'suppression-rules',
            title: 'Suppression rules',
            keywords: ['suppression', 'rule', 'tier'],
          },
          {
            id: 'security-pool',
            title: 'Approvers',
            keywords: ['security pool', 'assignee', 're-authentication'],
          },
          {
            id: 'approval-limits',
            title: 'Deadline and high risk',
            keywords: ['decision deadline', 'epss'],
          },
        ],
      },
    ],
  },
  {
    // What AI may do here and who may bring one. Pages that leave the AI
    // settings page (who may use AI) are added here.
    id: 'ai',
    title: 'AI',
    icon: Sparkles, // decoration-ok: the AI icon
    cluster: 'organization',
    items: [
      {
        // The organization's consent to AI triage (api: GET/PUT
        // /organization/settings/ai; the PUT is owners and administrators with
        // a recent sign-in). Nothing goes to an AI provider until it is on.
        id: 'ai',
        title: 'AI settings',
        menuTitle: 'General',
        description: 'What may be sent to an AI provider.',
        url: '/settings/ai',
        icon: Sparkles,
        permission: [Permission.AISettingsRead, Permission.AISettingsLimit],
        module: 'ai_triage',
        keywords: ['ai', 'llm', 'triage', 'consent', 'opt in', 'provider', 'data', 'privacy'],
        anchors: [
          { id: 'ai-triage', title: 'AI check', keywords: ['turn on', 'enable', 'triage'] },
          {
            id: 'ai-source',
            title: 'AI source',
            keywords: ['provider', 'key', 'model', 'test connection'],
          },
          {
            id: 'ai-use-cases',
            title: 'AI use cases',
            keywords: ['auto-apply', 'suggest', 'confidence', 'data class', 'restricted'],
          },
          {
            id: 'ai-auto-triage',
            title: 'Automatic check',
            keywords: ['auto', 'severity', 'delay'],
          },
          {
            id: 'ai-usage',
            title: 'AI use and limits',
            keywords: ['tokens', 'budget', 'limit', 'tlp'],
          },
          {
            id: 'ai-agents',
            title: 'AI agents',
            keywords: ['service account', 'owner', 'attest', 'pause', 'preset', 'triage'],
          },
          {
            id: 'ai-assistant',
            title: 'Assistant',
            keywords: ['ask', 'question', 'chat', 'help', 'conversation'],
          },
          {
            id: 'ai-masking',
            title: 'AI data masking',
            keywords: ['mask', 'placeholder', 'pseudonymise', 'redact', 'terms', 'preview'],
          },
        ],
      },
      {
        // Who holds ai:access:manage reads and changes it. No
        // module: the list also decides who may connect an outside AI app.
        id: 'aiAccess',
        title: 'Who can use AI',
        menuTitle: 'Who can use',
        description: 'The people and groups that can use AI.',
        url: '/settings/ai/access',
        icon: UserCheck,
        permission: Permission.AIAccessManage,
        keywords: ['ai', 'access', 'people', 'groups', 'allow', 'take work', 'permission'],
      },
      {
        id: 'ai-actions',
        title: 'When AI has to ask',
        menuTitle: 'When to ask',
        description: 'What AI may do at once, what a person confirms and what it may not do.',
        url: '/settings/ai/actions',
        icon: ListChecks,
        permission: Permission.AISettingsRead,
        keywords: ['ai', 'confirm', 'ask', 'read only', 'mcp', 'rights'],
      },
      {
        // Folders and files AI agents may cite (api: /ai/knowledge).
        id: 'ai-knowledge',
        title: 'Knowledge',
        description: 'Documents AI agents may read, written and approved here.',
        url: '/settings/ai/knowledge',
        icon: BookOpen,
        permission: Permission.AIKnowledgeRead,
        module: 'ai_triage',
        keywords: ['ai', 'knowledge', 'documents', 'markdown', 'runbook', 'cite', 'draft'],
      },
      {
        id: 'mcp',
        title: 'Outside AI apps (MCP)',
        menuTitle: 'Outside apps (MCP)',
        description: 'Let AI assistants work with your data over MCP; approve applications.',
        url: '/settings/mcp',
        icon: Bot,
        permission: [
          Permission.ApiKeysRead,
          Permission.AISettingsRead,
          Permission.AIConnectionsManage,
        ],
        keywords: ['mcp', 'claude', 'llm', 'assistant', 'publisher', 'approve', 'request'],
      },
    ],
  },
  {
    id: 'access',
    title: 'People',
    formerTitle: 'People and access',
    icon: Users,
    cluster: 'organization',
    items: [
      {
        id: 'members',
        title: 'Members',
        description: 'People in the organization, their roles and invitations.',
        url: '/settings/members',
        icon: Users,
        permission: Permission.MembersRead,
        keywords: ['users', 'invite', 'people'],
      },
      {
        id: 'teams',
        title: 'Teams',
        description: 'Groups of members, the assets they see, and the rules that assign assets.',
        url: '/settings/teams',
        icon: FolderKey,
        permission: Permission.GroupsRead,
        keywords: [
          'groups',
          'data scope',
          'assignment rules',
          'ownership',
          'routing',
          'members without a team',
          'default access',
        ],
      },
      {
        id: 'roles',
        title: 'Roles',
        description: 'Custom roles and the permissions they grant.',
        url: '/settings/roles',
        icon: Key,
        permission: Permission.RolesRead,
        keywords: ['rbac', 'permissions'],
      },
      {
        // An organization-owned identity for an integration, with its own
        // roles, teams and API keys. Not module gated: the API gates none of
        // its routes on the integrations module.
        id: 'service-accounts',
        title: 'Service accounts',
        description: 'Identities for integrations, with their own roles and API keys.',
        url: '/settings/service-accounts',
        icon: ServerCog,
        permission: Permission.MembersRead,
        keywords: [
          'service account',
          'machine',
          'bot',
          'integration identity',
          'api key',
          'non-human',
        ],
      },
      {
        id: 'api-keys',
        title: 'API keys',
        description: 'Keys for scripts and tools that call the API.',
        url: '/settings/api-keys',
        icon: KeyRound,
        permission: Permission.ApiKeysRead,
        keywords: ['token', 'programmatic', 'automation'],
      },
      {
        id: 'scim',
        title: 'Directory sync (SCIM)',
        menuTitle: 'Sync (SCIM)',
        description: 'Provision members from your identity provider.',
        url: '/settings/scim',
        icon: UserCog,
        permission: Permission.MembersRead,
        keywords: ['scim', 'provisioning', 'okta', 'entra', 'azure ad', 'directory'],
      },
    ],
  },
  {
    id: 'oversight',
    title: 'Security',
    formerTitle: 'Sign-in and security',
    icon: LockKeyhole,
    cluster: 'organization',
    items: [
      {
        // One page, two tabs: Sign-in (two-factor, re-verification, email
        // verification, IP allowlist) and Joining (who may join, personal
        // accounts, verified domains, trusted organizations, SSO changes).
        // Viewing needs team:update; saving is owner only in the API.
        id: 'sign-in',
        title: 'Sign-in',
        description: 'Two-factor, re-verification, the IP allowlist, and who may join.',
        url: '/settings/sign-in',
        icon: LockKeyhole,
        permission: Permission.TeamUpdate,
        keywords: [
          '2fa',
          'mfa',
          'ip allowlist',
          'authentication',
          'domains',
          'sso',
          'saml',
          'sign-in',
          'joining',
          'trusted organizations',
          'trust',
          'partner',
          'sso approvals',
          'identity provider',
        ],
        anchors: [
          {
            id: 'two-factor',
            title: 'Require two-factor authentication',
            keywords: ['2fa', 'mfa', 'totp'],
          },
          {
            id: 're-verification',
            title: 'Re-verification',
            keywords: ['step-up', 'reauthentication', 'confirm identity'],
          },
          { id: 'email-verification', title: 'Email verification', keywords: ['verify email'] },
          {
            id: 'ip-allowlist',
            title: 'IP allowlist',
            keywords: ['ip', 'network', 'cidr', 'whitelist'],
          },
          {
            id: 'invitations',
            title: 'Who may be invited',
            keywords: ['invite', 'external', 'guest'],
          },
          {
            id: 'allowed-domains',
            title: 'Allowed email domains',
            keywords: ['domain', 'restrict'],
          },
          { id: 'sso-member-approval', title: 'Approve new SSO members', keywords: ['jit', 'sso'] },
          {
            id: 'personal-accounts',
            title: 'Personal accounts and SSO exceptions',
            keywords: ['gmail', 'personal email', 'break-glass'],
          },
          {
            id: 'domains',
            title: 'Verified domains',
            keywords: ['domain', 'join', 'sign up', 'sso required', 'workspace', 'claim'],
          },
          {
            id: 'trusted-organizations',
            title: 'Trusted organizations',
            keywords: ['trust', 'partner', 'sister company', 'external', 'home realm'],
          },
          {
            id: 'sso-approvals',
            title: 'SSO changes waiting for an owner',
            keywords: ['sso approvals', 'saml', 'identity provider', 'approval', 'owner'],
          },
        ],
      },
      {
        // The organization's posture checks and score (api: GET
        // /organization/security-overview, owners and admins): the first page of
        // Oversight.
        id: 'security-overview',
        title: 'Security overview',
        menuTitle: 'Overview',
        description: 'A score and checklist of what to fix first in your organization.',
        url: '/settings/security',
        icon: ShieldAlert,
        permission: Permission.TeamUpdate,
        keywords: ['security', 'health', 'score', 'checklist', 'posture', '2fa', 'mfa'],
      },
      {
        id: 'audit-log',
        title: 'Audit log',
        menuTitle: 'Audit log',
        description: 'Who did what, and when, across the organization.',
        url: '/settings/audit-log',
        icon: History,
        permission: Permission.AuditRead,
        keywords: ['audit trail', 'events', 'compliance'],
      },
      {
        // Time-boxed, read-only, audited access for platform support (api
        // RFC-063): owners grant, owners and admins revoke and see history.
        id: 'support-access',
        title: 'Support access',
        description: 'Let platform support read your data for a limited time.',
        url: '/settings/support-access',
        icon: LifeBuoy,
        permission: Permission.TeamUpdate,
        keywords: ['support', 'help', 'troubleshoot', 'grant', 'revoke', 'case'],
      },
    ],
  },
  {
    id: 'findings',
    title: 'Findings and assets',
    icon: FileWarning,
    cluster: 'work',
    items: [
      {
        id: 'finding-lifecycle',
        title: 'Finding lifecycle',
        menuTitle: 'Lifecycle',
        description: 'Your own sub-statuses, moves and the requirements each move needs.',
        url: '/settings/finding-lifecycle',
        icon: GitBranch,
        permission: Permission.FindingsRead,
        module: 'findings',
        keywords: ['sub-status', 'status', 'transition', 'move', 'lifecycle', 'publish'],
        anchors: [
          {
            id: 'closing-mode',
            title: 'Closing findings',
            keywords: ['auto close', 'auto-resolve', 'ready to close', 'review', 'critical'],
          },
        ],
      },
      {
        id: 'branch-status',
        title: 'Branch status',
        description: "When a branch's finding state reads not scanned since.",
        url: '/settings/branch-status',
        icon: GitCompareArrows,
        permission: Permission.SettingsRead,
        keywords: ['branch', 'protected', 'release', 'not scanned', 'stale', 'backport'],
      },
      {
        id: 'leaked-credentials',
        title: 'Leaked credentials',
        menuTitle: 'Leaked credentials',
        description: 'Whether imported leaked passwords, tokens and keys are kept.',
        url: '/settings/leaked-credentials',
        icon: KeyRound,
        permission: Permission.TeamUpdate,
        module: KEY_CHECK_SHOWN ? undefined : 'credentials',
        keywords: [
          'credentials',
          'leak',
          'breach',
          'password',
          'secret',
          'store',
          'reveal',
          'fingerprint',
        ],
      },
      {
        id: 'sla-policies',
        title: 'SLA policies',
        menuTitle: 'SLA',
        description: 'Remediation deadlines per severity.',
        url: '/settings/sla-policies',
        icon: Timer,
        permission: Permission.SLARead,
        module: 'sla',
        keywords: ['sla', 'deadline', 'due date'],
      },
      {
        id: 'pentest-methodology',
        title: 'Pentest methodology',
        menuTitle: 'Pentest',
        description:
          'Campaign types, methodologies, checklists, the finding library and report templates.',
        url: '/settings/pentest',
        icon: Crosshair,
        permission: Permission.PentestRead,
        module: 'pentest',
        keywords: [
          'pentest',
          'campaign types',
          'methodology',
          'checklist',
          'checklists',
          'finding library',
          'templates',
          'report templates',
          'word',
          'docx',
        ],
      },
      {
        id: 'risk-scoring',
        section: 'risk',
        title: 'Risk scoring',
        description: 'How asset risk scores are weighted.',
        url: '/settings/risk-scoring',
        icon: Scale,
        permission: Permission.TeamUpdate,
        keywords: ['score', 'weights', 'presets'],
        anchors: [
          {
            id: 'floor-unowned-toggle',
            title: 'Unowned findings at P2',
            keywords: ['owner', 'floor', 'unowned'],
          },
          {
            id: 'ctem-toggle',
            title: 'CTEM bonus points',
            keywords: ['bonus', 'exposure', 'pii'],
          },
        ],
      },
      {
        id: 'vulnerability-matching',
        section: 'risk',
        title: 'Vulnerability matching',
        description: 'Which CVEs affecting your software versions become findings.',
        url: '/settings/vulnerability-matching',
        icon: Bug,
        permission: Permission.TeamUpdate,
        keywords: ['cve', 'version', 'software', 'nvd', 'banner', 'match'],
      },
      {
        id: 'emerging-threats',
        section: 'risk',
        title: 'Emerging threats',
        description: 'When new or newly exploited CVEs alert you, and how.',
        url: '/settings/emerging-threats',
        icon: Siren,
        permission: Permission.TeamUpdate,
        keywords: ['cve', 'kev', 'epss', 'alert', 'digest', 'quiet hours', 'exploited', 'zero-day'],
      },
      {
        id: 'license-policy',
        section: 'risk',
        title: 'License policy',
        menuTitle: 'Licenses',
        description: 'Which open-source licenses your packages may use, and which open findings.',
        url: '/settings/license-policy',
        icon: FileBadge,
        permission: Permission.SettingsRead,
        keywords: ['license', 'spdx', 'copyleft', 'gpl', 'sbom', 'compliance'],
      },
      {
        id: 'asset-sources',
        section: 'assets',
        title: 'Asset sources',
        description: 'Which source decides asset criticality, owner and exposure.',
        url: '/settings/asset-sources',
        icon: GitMerge,
        permission: Permission.TeamUpdate,
        keywords: ['source', 'precedence', 'integration', 'import', 'scan', 'lock', 'conflict'],
      },
      {
        id: 'asset-lifecycle',
        section: 'assets',
        title: 'Asset lifecycle',
        description: 'When stale assets are retired automatically.',
        url: '/settings/asset-lifecycle',
        icon: Clock,
        permission: Permission.TeamUpdate,
        keywords: ['stale', 'retire', 'archive'],
      },
    ],
  },
  {
    id: 'scanning',
    title: 'Scanning',
    icon: Radar,
    cluster: 'work',
    items: [
      {
        id: 'scope-policy',
        title: 'Scope policy',
        menuTitle: 'Scope',
        description: 'Who widens scope, how many approve, one-off entries and discovered names.',
        url: '/settings/scope',
        icon: Crosshair,
        permission: Permission.ScopeRead,
        module: 'scope_config',
        keywords: ['scope', 'approvals', 'one-off', 'exception', 'tier', 'auto-join', 'proof'],
        anchors: [
          {
            id: 'scope-approval-policy',
            title: 'Changes',
            keywords: ['approvers', 'who widens scope', 'one-off', 'scope approval policy'],
          },
          {
            id: 'scope-found-assets',
            title: 'Found assets',
            keywords: [
              'not decided',
              'unclassified',
              'auto-join',
              'addresses',
              'provider addresses',
            ],
          },
          {
            id: 'scope-limits',
            title: 'Limits',
            keywords: ['range', 'cidr', 'widest range', 'coverage', 'ci proof'],
          },
          {
            id: 'proof',
            title: 'Proved domains',
            keywords: ['domain proof', 'verified domain', 'dns txt', 'prove ownership'],
          },
        ],
      },
      {
        id: 'scan-approval',
        title: 'Scan approval',
        menuTitle: 'Approval',
        description: 'Which scans need a person’s approval before they run: off by default.',
        url: '/settings/scanning/scan-approval',
        icon: ShieldCheck,
        permission: Permission.ScansRead,
        module: 'scans',
        keywords: [
          'approval',
          'approve',
          'governance',
          'intrusive',
          'change advisory',
          'four eyes',
        ],
      },
      {
        id: 'scan-windows',
        title: 'Scan windows',
        menuTitle: 'Time windows',
        description: 'When scans may touch which targets: testing windows and blackouts.',
        url: '/settings/scanning/scan-windows',
        icon: CalendarClock,
        permission: Permission.ScansRead,
        module: 'scans',
        keywords: [
          'business hours',
          'maintenance window',
          'change freeze',
          'blackout',
          'testing window',
          'freeze window',
          'schedule',
        ],
      },
      {
        // The sensor scan-job controls of the security settings section (the
        // same API section as Authentication, owner only to change): what
        // jobs may do on the organization's sensors.
        id: 'sensor-safety',
        title: 'Sensor job safety',
        menuTitle: 'Sensor safety',
        description:
          'What scan jobs may do on your sensors: private targets, callbacks, custom templates, TLS.',
        url: '/settings/scanning/sensor-safety',
        icon: ShieldHalf,
        permission: Permission.TeamUpdate,
        module: 'sensors',
        keywords: [
          'interactsh',
          'out-of-band',
          'custom templates',
          'tls',
          'private targets',
          'local policy',
          'shared sensors',
          'key binding',
        ],
        anchors: [
          {
            id: 'private-targets',
            title: 'Private targets need a sensor-local policy',
            keywords: ['rfc 1918', 'internal'],
          },
          {
            id: 'opt-ins',
            title: 'Out-of-band callbacks and custom templates',
            keywords: ['interactsh', 'oob', 'templates'],
          },
          {
            id: 'tool-http',
            title: 'TLS of scan tools',
            keywords: ['certificate', 'insecure'],
          },
          {
            id: 'sensor-policies',
            title: 'Sensor identity and key binding',
            keywords: ['identity', 'key binding'],
          },
          {
            id: 'shared-sensors',
            title: 'Shared sensors',
            keywords: ['platform sensors', 'opt out'],
          },
        ],
      },
      {
        // The scan identification part of the security settings section
        // (owner only to change): the User-Agent and headers scans send.
        id: 'scan-identification',
        title: 'Scan identification',
        menuTitle: 'Identification',
        description: 'The User-Agent and headers your scans send, so targets recognize them.',
        url: '/settings/scanning/identification',
        icon: Fingerprint,
        permission: Permission.TeamUpdate,
        module: 'sensors',
        keywords: [
          'user-agent',
          'header',
          'waf',
          'siem',
          'marker',
          'identify',
          'allowlist',
          'bypass token',
        ],
        anchors: [
          { id: 'user-agent', title: 'User-Agent of scan tools', keywords: ['user agent'] },
          { id: 'headers', title: 'Request headers', keywords: ['custom header', 'x-scanner'] },
        ],
      },
      {
        id: 'scan-profiles',
        title: 'Scan profiles',
        menuTitle: 'Profiles',
        description: 'Reusable scan configurations: tools, intensity and duration.',
        url: '/settings/scanning/profiles',
        icon: FileSliders,
        permission: Permission.ScanProfilesRead,
        module: 'scans',
        keywords: ['profiles', 'scan config'],
      },
    ],
  },
  {
    id: 'tools',
    title: 'Tools and sensors',
    icon: Wrench,
    cluster: 'platform',
    items: [
      {
        id: 'tools',
        title: 'Tools',
        description: 'The tools your sensors have, and whether a scan can run with each.',
        url: '/settings/scanning/tools',
        icon: Wrench,
        permission: Permission.ToolsRead,
        module: 'scans',
        keywords: ['scanners', 'tool registry', 'tool availability'],
      },
      {
        id: 'tool-defaults',
        title: 'Tool defaults',
        menuTitle: 'Defaults',
        description: 'Default options for each tool on every sensor; a sensor can override them.',
        url: '/settings/scanning/tool-defaults',
        icon: SlidersHorizontal,
        permission: Permission.SensorsRead,
        module: 'sensors',
        keywords: ['tool settings', 'rate limit', 'concurrency', 'timeout', 'retries', 'options'],
      },
      {
        id: 'capabilities',
        title: 'Tool capabilities',
        menuTitle: 'Capabilities',
        description: 'The capability taxonomy that tools are matched on.',
        url: '/settings/scanning/capabilities',
        icon: Zap,
        permission: Permission.ToolsRead,
        module: 'scans',
        keywords: ['taxonomy'],
      },
      {
        id: 'sensor-products',
        title: 'Sensor releases',
        description: 'Latest and minimum release of the sensors your organization builds.',
        url: '/settings/scanning/sensor-products',
        icon: Package,
        permission: Permission.SensorsRead,
        module: 'sensors',
        keywords: ['custom sensor', 'sdk-go', 'release', 'update available', 'unsupported'],
      },
      {
        id: 'proxies',
        title: 'Proxies',
        description:
          "Send your sensors' scan traffic through proxies, with automatic health checks.",
        url: '/settings/scanning/proxies',
        icon: Waypoints,
        permission: Permission.SensorEgressRead,
        module: 'sensors',
        keywords: ['proxy', 'socks5', 'http connect', 'egress', 'network path', 'outbound'],
      },
      {
        // Signed content packages from the catalog (api RFC-099): read with
        // content:read; installs and approvals need content:install.
        id: 'content',
        section: 'detection',
        title: 'Content catalog',
        description: 'Signed rules, templates and other packages: install, update and approve.',
        url: '/settings/content',
        icon: Package,
        permission: Permission.ContentRead,
        module: 'scanner_templates',
        keywords: ['content', 'packages', 'catalog', 'install', 'rules', 'templates', 'signed'],
      },
      {
        id: 'scanner-templates',
        section: 'detection',
        title: 'Scanner templates',
        description: 'Custom Nuclei, Semgrep and Betterleaks templates.',
        url: '/settings/scanning/templates',
        icon: FileCode2,
        permission: Permission.ScannerTemplatesRead,
        module: 'scanner_templates',
        keywords: ['nuclei', 'semgrep', 'betterleaks', 'gitleaks', 'rules'],
      },
      {
        // Organization detection rules (api docs/architecture/rule-packs.md):
        // read with scans:content:read; changes need scans:content:write.
        id: 'detectionRules',
        section: 'detection',
        title: 'Detection rules',
        description: 'Rules that name technologies and find exposed secrets in scan results.',
        url: '/settings/scanning/detection-rules',
        icon: ScanSearch,
        permission: Permission.ContentPacksRead,
        module: 'scanner_templates',
        keywords: ['fingerprint', 'technology', 'secret', 'token', 'regex', 'rule', 'sensitive'],
      },
      {
        // Organization wordlists (api docs/architecture/wordlists.md): read
        // with scans:content:read; changes need scans:content:write.
        id: 'wordlists',
        section: 'detection',
        title: 'Wordlists',
        description: 'Words subdomain discovery tries under your domains.',
        url: '/settings/scanning/wordlists',
        icon: ListChecks,
        permission: Permission.ContentPacksRead,
        module: 'scanner_templates',
        keywords: [
          'wordlist',
          'subdomain',
          'brute force',
          'enumeration',
          'dns',
          'labels',
          'discovery',
        ],
      },
      {
        id: 'scanner-content',
        section: 'content',
        title: 'Content freshness',
        description: 'How fresh vulnerability databases, templates and rules must be.',
        url: '/settings/scanning/content',
        icon: DatabaseZap,
        permission: Permission.SensorsRead,
        module: 'sensors',
        keywords: ['trivy db', 'nuclei templates', 'semgrep rules', 'staleness', 'pin', 'update'],
      },
      {
        id: 'source-credentials',
        section: 'content',
        title: 'Template source credentials',
        menuTitle: 'Template credentials',
        description: 'Encrypted credentials that template sources use to fetch.',
        url: '/settings/scanning/credentials',
        icon: Lock,
        permission: Permission.SecretStoreRead,
        module: 'scans',
        keywords: ['secret store', 'secrets', 'tokens', 'git token'],
      },
      {
        id: 'tool-sources',
        section: 'content',
        title: 'Tool source keys',
        description:
          "API keys of third-party sources your scan tools query, such as subfinder's passive sources. Used only by your organization's scans.",
        url: '/settings/scanning/tool-sources',
        icon: KeyRound,
        permission: Permission.SecretStoreRead,
        module: 'scans',
        keywords: ['api key', 'subfinder', 'passive sources', 'securitytrails', 'shodan', 'censys'],
      },
    ],
  },
  {
    id: 'integrations',
    title: 'Integrations',
    icon: Puzzle,
    cluster: 'platform',
    items: [
      {
        id: 'all-integrations',
        title: 'All integrations',
        menuTitle: 'All',
        description: 'Every connection and its status.',
        url: '/settings/integrations',
        icon: Puzzle,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['connections', 'catalog'],
      },
      {
        id: 'source-control',
        title: 'Source control',
        menuTitle: 'Source control',
        description: 'GitHub, GitLab, Bitbucket and Azure DevOps.',
        url: '/settings/integrations/scm',
        icon: GitBranch,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['scm', 'github', 'gitlab', 'bitbucket', 'azure devops'],
      },
      {
        id: 'vulnerability-scanners',
        title: 'Vulnerability scanners',
        menuTitle: 'Scanners',
        description: 'Import Nessus and Tenable scan exports.',
        url: '/settings/integrations/scanners',
        icon: ShieldCheck,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['tenable', 'nessus', 'import'],
      },
      {
        id: 'ticketing',
        title: 'Ticketing',
        menuTitle: 'Ticketing',
        description: 'Jira and other ticketing systems.',
        url: '/settings/integrations/ticketing',
        icon: ListChecks,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: [
          'jira',
          'servicenow',
          'tickets',
          'field mapping',
          'fields',
          'workflow',
          'status',
        ],
        anchors: [
          {
            id: 'field-mapping',
            title: 'Field mapping',
            keywords: ['fields', 'workflow', 'status', 'jira'],
          },
        ],
      },
      {
        id: 'import-mappings',
        title: 'Import mappings',
        menuTitle: 'Imports',
        description: 'Turn CSV, JSON or XML exports into findings and assets.',
        url: '/settings/integrations/import-mappings',
        icon: FileSpreadsheet,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['import', 'csv', 'xml', 'json', 'mapping', 'spreadsheet', 'export'],
      },
      {
        id: 'notification-channels',
        title: 'Notification channels',
        description: 'Slack, Teams, Telegram and webhook alerts for the organization.',
        url: '/settings/integrations/notifications',
        icon: MessageSquare,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['slack', 'teams', 'telegram', 'webhook', 'outbox'],
      },
      {
        id: 'siem',
        title: 'Event forwarding',
        description: 'Forward security events to Splunk.',
        url: '/settings/integrations/siem',
        icon: Shield,
        permission: Permission.IntegrationsRead,
        module: 'integrations',
        keywords: ['splunk', 'hec', 'events'],
      },
    ],
  },
]

/** Every item, in rail order. */
/** The core pages plus the pages the build's extension adds (none by default). */
export const settingsNav: SettingsNavGroup[] = mergeSettingsGroups(
  coreSettingsNav,
  webExtension.settingsItems,
  isGrantOn
)

export const settingsNavItems: SettingsNavItem[] = settingsNav.flatMap((g) => g.items)

/**
 * Routes under /settings that keep the app sidebar: creating a new
 * organization is onboarding, not configuration.
 */
const APP_SHELL_UNDER_SETTINGS = ['/settings/tenant/create']

function underPath(pathname: string, base: string): boolean {
  return pathname === base || pathname.startsWith(`${base}/`)
}

/** The page settings opens on for most people who set an organization up. */
const HOME_ITEM = 'org-general'

/**
 * Where /settings lands: General, or for a person who may not open it the
 * first page of the menu they may open. `items` are the visible ones, in menu
 * order; "You" needs no role, so there is always one.
 */
export function settingsHome(items: readonly Pick<SettingsNavItem, 'id' | 'url'>[]): string {
  return (items.find((i) => i.id === HOME_ITEM) ?? items[0])?.url ?? '/settings/me'
}

/** Whether `pathname` renders the settings shell instead of the app sidebar. */
export function isSettingsShellPath(pathname: string): boolean {
  if (APP_SHELL_UNDER_SETTINGS.some((p) => underPath(pathname, p))) return false
  if (underPath(pathname, '/settings')) return true
  return settingsNavItems.some((item) => underPath(pathname, item.url))
}

/** The rail item for `pathname`: the longest item url it sits under. */
export function activeSettingsItem(
  pathname: string,
  items: readonly SettingsNavItem[] = settingsNavItems
): SettingsNavItem | undefined {
  return items
    .filter((item) => underPath(pathname, item.url))
    .sort((a, b) => b.url.length - a.url.length)[0]
}

/** Case- and accent-insensitive match of a filter query against an item. */
export function matchesSettingsQuery(
  item: SettingsNavItem,
  query: string,
  labels: { title: string; description: string; group: string }
): boolean {
  return matchesAllWords(query, [
    labels.title,
    item.menuTitle ?? '',
    labels.description,
    labels.group,
    item.title,
    ...(item.keywords ?? []),
  ])
}
