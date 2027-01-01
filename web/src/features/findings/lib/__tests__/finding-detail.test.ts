import { describe, expect, it } from 'vitest'
import type { ApiFinding } from '../../api/finding-api.types'
import {
  findingDescription,
  findingShortName,
  isTriageLocked,
  toFindingDetail,
} from '../finding-detail'
import { riskSignals } from '../finding-signals'
import { dependencyVia, fixGuidance, upgradeCommands } from '../fix-guidance'

/** The live reference finding: cross-spawn ReDoS on demo-web-storefront. */
function crossSpawn(over: Partial<ApiFinding> = {}): ApiFinding {
  return {
    id: 'dcdc3001-0000-0000-0000-000000000006',
    tenant_id: 't',
    asset_id: 'dcdc1111-0000-0000-0000-000000000001',
    asset: {
      id: 'dcdc1111-0000-0000-0000-000000000001',
      name: 'demo-web-storefront',
      type: 'web_application',
      criticality: 'critical',
      exposure: 'public',
      is_internet_accessible: true,
    },
    source: 'sca',
    tool_name: 'npm-audit',
    tool_version: '10.2.4',
    message: 'cross-spawn ReDoS vulnerability',
    description: 'cross-spawn ReDoS vulnerability',
    severity: 'high',
    cvss_score: 7.5,
    cve_id: 'CVE-2024-21538',
    status: 'new',
    is_triaged: false,
    fingerprint: 'fp',
    created_at: '2026-05-10T12:22:38Z',
    updated_at: '2026-05-10T12:22:38Z',
    first_detected_at: '2026-05-07T12:22:38Z',
    last_seen_at: '2026-05-10T12:22:38Z',
    sla_status: 'overdue',
    sla_deadline: '2026-05-12T12:22:38Z',
    priority_class: 'P1',
    priority_class_reason: 'high severity, reachable, no compensating controls',
    is_reachable: true,
    reachable_from_count: 1,
    is_internet_accessible: true,
    is_in_kev: false,
    component: {
      id: 'c',
      package_id: 'p',
      name: 'cross-spawn',
      version: '7.0.3',
      ecosystem: 'npm',
      purl: 'pkg:npm/cross-spawn@7.0.3',
      fixed_in: '7.0.5',
      dependency_type: 'transitive',
      manifest_file: 'package.json',
      depth: 2,
    },
    vulnerability: {
      id: 'v',
      cve_id: 'CVE-2024-21538',
      title: 'cross-spawn ReDoS',
      description:
        'Regular expression denial of service in cross-spawn package via crafted argument.',
      cvss_score: 7.5,
      cvss_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H',
      epss_score: 0.00868,
      epss_percentile: 57.276,
      exploit_available: false,
      exploit_maturity: 'none',
      fixed_versions: ['7.0.5', '6.0.6'],
      published_at: '2024-11-08T05:15:00Z',
    },
    ...over,
  } as ApiFinding
}

describe('toFindingDetail', () => {
  it('maps the scanner facts, both vectors and the scanner output (research 24 P0-3)', () => {
    const d = toFindingDetail(
      crossSpawn({
        family: 'General',
        vpr_score: 8.9,
        cvss_version: '3.x',
        cve_ids: ['CVE-2024-21538', 'CVE-2024-0001'],
        patch_published_at: '2024-01-01T00:00:00Z',
        exploit_available: true,
        network_port: 443,
        network_transport: 'tcp',
        network_service: 'https',
        cvss_v2_vector: 'AV:N/AC:L/Au:N/C:P/I:N/A:N',
        cvss_v3_vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        scanner_output: {
          text: 'raw <b>output</b>',
          updated_at: '2026-10-01T00:00:00Z',
          truncated: false,
        },
      })
    )
    expect(d.scannerFacts).toMatchObject({
      family: 'General',
      vprScore: 8.9,
      cvssVersion: '3.x',
      cveIds: ['CVE-2024-21538', 'CVE-2024-0001'],
      exploitAvailable: true,
      networkPort: 443,
      cvssV2Vector: 'AV:N/AC:L/Au:N/C:P/I:N/A:N',
    })
    expect(d.scannerOutput).toEqual({
      text: 'raw <b>output</b>',
      updatedAt: '2026-10-01T00:00:00Z',
      truncated: false,
    })
    // The finding's own exploit verdict (the column) raises the exploitation signal.
    expect(riskSignals(d).some((s) => s.key === 'exploit' && s.label === 'Public exploit')).toBe(
      true
    )
    expect(toFindingDetail(crossSpawn()).scannerOutput).toBeUndefined()
  })

  // UX-371: the severity control shows only the finding's own score; the
  // score of its CVE still fills the Identifiers and scores section.
  it("keeps the finding's own CVSS score apart from its CVE's", () => {
    const own = toFindingDetail(crossSpawn())
    expect(own.cvss).toBe(7.5)
    expect(own.cvssOwn).toBe(7.5)
    const fromCve = toFindingDetail(
      crossSpawn({
        cvss_score: undefined,
        vulnerability: { cve_id: 'CVE-2024-21538', cvss_score: 9.3 },
      } as Partial<ApiFinding>)
    )
    expect(fromCve.cvss).toBe(9.3)
    expect(fromCve.cvssOwn).toBeUndefined()
  })

  it('shows the feed exploitation evidence with its source beside the scanner verdict', () => {
    const d = toFindingDetail(
      crossSpawn({
        exploit_available: true,
        exploit_feed: 'active',
        exploit_feed_source: 'cisa_ssvc',
        exploit_feed_at: '2026-03-01T00:00:00Z',
      })
    )
    expect(d.exploitFeed).toEqual({
      exploitation: 'active',
      source: 'cisa_ssvc',
      at: '2026-03-01T00:00:00Z',
    })
    const signals = riskSignals(d)
    const feed = signals.find((s) => s.key === 'exploitFeed')
    expect(feed).toMatchObject({
      label: 'Exploited in the wild (CISA SSVC)',
      effect: 'raises',
      detail: 'Reported by CISA SSVC, updated 2026-03-01',
    })
    // Both values are kept: the scanner's own verdict is still its own signal.
    expect(signals.some((s) => s.key === 'exploit' && s.label === 'Public exploit')).toBe(true)

    const poc = riskSignals(
      toFindingDetail(crossSpawn({ exploit_feed: 'poc', exploit_feed_source: 'cisa_ssvc' }))
    ).find((s) => s.key === 'exploitFeed')
    expect(poc?.label).toBe('Public proof-of-concept exploit (CISA SSVC)')
    // "none" changes nothing and adds no signal.
    const none = toFindingDetail(
      crossSpawn({ exploit_feed: 'none', exploit_feed_source: 'cisa_ssvc' })
    )
    expect(riskSignals(none).some((s) => s.key === 'exploitFeed')).toBe(false)
    expect(toFindingDetail(crossSpawn()).exploitFeed).toBeUndefined()
  })

  it('maps the CTEM signals the old page dropped', () => {
    const f = toFindingDetail(crossSpawn())
    expect(f.priorityClass).toBe('P1')
    expect(f.priorityClassReason).toMatch(/reachable/)
    expect(f.slaDeadline).toBe('2026-05-12T12:22:38Z')
    expect(f.reachableFromCount).toBe(1)
    expect(f.isInternetAccessible).toBe(true)
    // EPSS is on the CVE record, not on the finding row.
    expect(f.epssScore).toBe(0.00868)
    expect(f.epssPercentile).toBe(57.276)
    expect(f.cvssVector).toMatch(/^CVSS:3.1/)
    expect(f.assets[0]).toMatchObject({
      name: 'demo-web-storefront',
      criticality: 'critical',
      exposure: 'public',
    })
    expect(f.component).toMatchObject({ name: 'cross-spawn', fixedIn: '7.0.5' })
    expect(f.advisory?.fixedVersions).toEqual(['7.0.5', '6.0.6'])
  })

  it('names the page by CVE and package, not by its ID', () => {
    expect(findingShortName(toFindingDetail(crossSpawn()))).toBe('CVE-2024-21538 (cross-spawn)')
    expect(
      findingShortName(toFindingDetail(crossSpawn({ cve_id: undefined, vulnerability: undefined })))
    ).toBe('cross-spawn ReDoS vulnerability')
  })

  it('reads the advisory when the scanner repeats the title as the description', () => {
    const d = findingDescription(toFindingDetail(crossSpawn()))
    expect(d.fromAdvisory).toBe(true)
    expect(d.text).toMatch(/^Regular expression denial of service/)
    const own = findingDescription(
      toFindingDetail(crossSpawn({ description: 'A real, scanner-written explanation.' }))
    )
    expect(own).toEqual({ text: 'A real, scanner-written explanation.', fromAdvisory: false })
    // No description, but a message that says more than the title.
    const msg = findingDescription(
      toFindingDetail(
        crossSpawn({
          title: 'Stripe live secret key committed',
          description: undefined,
          message: 'Found a Stripe Access Token.',
          vulnerability: undefined,
        })
      )
    )
    expect(msg).toEqual({ text: 'Found a Stripe Access Token.', fromAdvisory: false })
  })
})

describe('riskSignals', () => {
  it('stacks exploitation, exposure and impact for the reference finding', () => {
    const s = riskSignals(toFindingDetail(crossSpawn()))
    const labels = s.map((x) => x.label)
    expect(labels).toEqual([
      'No known exploit',
      'EPSS 0.87%, 57th percentile',
      'Internet-facing',
      'Reachable from 1 entry point',
      'Critical asset',
    ])
    expect(s.find((x) => x.key === 'exploit')?.effect).toBe('lowers')
    expect(s.find((x) => x.key === 'epss')?.effect).toBe('neutral')
    expect(s.find((x) => x.key === 'internet')?.effect).toBe('raises')
  })

  it('puts KEV first and never claims "no exploit" for a KEV CVE', () => {
    const f = toFindingDetail(
      crossSpawn({
        is_in_kev: true,
        kev_due_date: '2026-01-01',
        vulnerability: {
          ...crossSpawn().vulnerability!,
          exploit_maturity: 'weaponized',
          epss_score: 0.94,
        },
      })
    )
    const s = riskSignals(f)
    expect(s[0]).toMatchObject({ key: 'kev', effect: 'raises' })
    expect(s.find((x) => x.key === 'exploit')?.label).toBe('Weaponized exploit')
    expect(s.find((x) => x.key === 'epss')?.effect).toBe('raises')
  })

  it('says reachability is unknown for a repository with no exposure data', () => {
    const f = toFindingDetail(
      crossSpawn({
        asset: {
          id: 'dcdc1111-0000-0000-0000-000000000002',
          name: 'gitlab.com/acme/app',
          type: 'repository',
          criticality: 'medium',
          exposure: 'unknown',
        },
        is_reachable: false,
        reachable_from_count: 0,
        is_internet_accessible: false,
      })
    )
    const s = riskSignals(f)
    expect(s.find((x) => x.key === 'reachability-unknown')).toMatchObject({
      label: 'Reachability unknown',
      effect: 'neutral',
    })
    expect(s.some((x) => x.label.toLowerCase().includes('not reachable'))).toBe(false)
  })

  it('does not call a reachable finding unknown', () => {
    expect(
      riskSignals(toFindingDetail(crossSpawn())).some((x) => x.key === 'reachability-unknown')
    ).toBe(false)
  })

  it('translates the labels through the given t', () => {
    const t = (key: string) => `[${key}]`
    expect(riskSignals(toFindingDetail(crossSpawn()), t).map((x) => x.label)).toContain(
      '[findings.signals.internetFacing]'
    )
  })

  it('says nothing about exploits when there is no advisory', () => {
    const f = toFindingDetail(crossSpawn({ vulnerability: undefined, cve_id: undefined }))
    expect(riskSignals(f).some((x) => x.key === 'exploit')).toBe(false)
  })
})

describe('fixGuidance', () => {
  it('never uses a list of release-line fixes as the version to upgrade to', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          vulnerability: undefined,
          component: { id: 'c', name: 'Django', version: '4.2.20', ecosystem: 'pypi' },
          metadata: { fixed_version: '5.2.8, 5.1.14, 4.2.26' },
        })
      )
    )
    expect(g?.kind).not.toBe('upgrade')
  })

  it('takes other release lines from the component when there is no CVE record', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          vulnerability: undefined,
          component: {
            id: 'c',
            name: 'Django',
            version: '4.2.20',
            ecosystem: 'pypi',
            fixed_in: '4.2.26',
            fixed_versions: ['5.2.8', '5.1.14', '4.2.26'],
          },
        })
      )
    )
    if (g?.kind !== 'upgrade') throw new Error('expected an upgrade')
    expect(g.to).toBe('4.2.26')
    expect(g.otherFixedVersions).toEqual(['5.2.8', '5.1.14'])
    expect(g.majorUpgrade).toBe(false)
  })

  it('turns the reference finding into an upgrade with an npm override', () => {
    const g = fixGuidance(toFindingDetail(crossSpawn()))
    expect(g).toMatchObject({
      kind: 'upgrade',
      packageName: 'cross-spawn',
      from: '7.0.3',
      to: '7.0.5',
      dependencyType: 'transitive',
      otherFixedVersions: ['6.0.6'],
    })
    if (g?.kind !== 'upgrade') throw new Error('expected an upgrade')
    expect(g.commands[0].code).toContain('"cross-spawn": "^7.0.5"')
  })

  it('keeps the chain that brings a transitive package in, without the package itself', () => {
    expect(
      dependencyVia(['express@4.17.1', 'body-parser@1.19.0'], 'body-parser', '1.19.0')
    ).toEqual(['express@4.17.1'])
    expect(dependencyVia(['lodash@4.17.20'], 'lodash', '4.17.20')).toBeUndefined()
    expect(dependencyVia(['requests', 'urllib3'], 'urllib3', '1.26.0')).toEqual(['requests'])
    expect(dependencyVia(undefined, 'x', '1')).toBeUndefined()
  })

  it('maps the dependency path and the lock file line from the API', () => {
    const d = toFindingDetail({
      ...crossSpawn(),
      component: {
        ...crossSpawn().component!,
        dependency_path: ['express@4.17.1', 'cross-spawn@7.0.3'],
        manifest_file: 'package-lock.json',
        manifest_line: 34,
      },
    })
    expect(d.component).toMatchObject({
      dependencyPath: ['express@4.17.1', 'cross-spawn@7.0.3'],
      manifestLine: 34,
    })
    const g = fixGuidance(d)
    if (g?.kind !== 'upgrade') throw new Error('expected an upgrade')
    expect(g.via).toEqual(['express@4.17.1'])
    expect(g.manifestLine).toBe(34)
  })

  it('installs a direct npm dependency directly', () => {
    expect(upgradeCommands('npm', 'lodash', '4.17.21', 'direct')[0].code).toBe(
      'npm install lodash@^4.17.21'
    )
    expect(upgradeCommands('go', 'golang.org/x/crypto', '0.31.0')[0].code).toBe(
      'go get golang.org/x/crypto@v0.31.0'
    )
    expect(upgradeCommands('pypi', 'django', '4.2.17')[0].code).toBe('pip install "django>=4.2.17"')
    expect(upgradeCommands('unknown-eco', 'x', '1')).toEqual([])
  })

  it('writes the Maven group and artifact apart, whichever separator the name has', () => {
    for (const name of ['org.springframework:spring-web', 'org.springframework/spring-web']) {
      expect(upgradeCommands('maven', name, '6.0.17')[0].code).toBe(
        '<dependency>\n  <groupId>org.springframework</groupId>\n  <artifactId>spring-web</artifactId>\n  <version>6.0.17</version>\n</dependency>'
      )
    }
  })

  it('offers no Maven snippet when the group is not known', () => {
    for (const name of [
      'spring-web',
      ':spring-web',
      '/spring-web',
      'org.springframework:',
      'a:b:c',
    ]) {
      expect(upgradeCommands('maven', name, '6.0.17')).toEqual([])
    }
  })

  it('keeps the slash that belongs to an npm scope or a Go path', () => {
    expect(upgradeCommands('npm', '@babel/core', '7.26.0', 'direct')[0].code).toBe(
      'npm install @babel/core@^7.26.0'
    )
    expect(upgradeCommands('npm', '@babel/core', '7.26.0', 'transitive')[0].code).toContain(
      '"@babel/core": "^7.26.0"'
    )
    expect(upgradeCommands('go', 'github.com/example/mod/v2', 'v2.3.1')[0].code).toBe(
      'go get github.com/example/mod/v2@v2.3.1'
    )
  })

  it('says there is no fix when the advisory lists none', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          component: { ...crossSpawn().component!, fixed_in: undefined },
          vulnerability: { ...crossSpawn().vulnerability!, fixed_versions: [] },
        })
      )
    )
    expect(g).toEqual({ kind: 'no-fix', packageName: 'cross-spawn', from: '7.0.3' })
  })

  it('asks to revoke and rotate an exposed secret', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          source: 'secret',
          component: undefined,
          vulnerability: undefined,
          secret_type: 'api_key',
          secret_service: 'Stripe',
          secret_in_history_only: true,
        })
      )
    )
    expect(g?.kind).toBe('rotate-secret')
    if (g?.kind !== 'rotate-secret') throw new Error()
    expect(g.steps[0]).toMatch(/Revoke the exposed Stripe credential/)
    expect(g.steps[2]).toMatch(/history/)
  })

  it('shows expected vs actual for a misconfiguration', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          source: 'iac',
          component: undefined,
          vulnerability: undefined,
          misconfig_policy_id: 'AVD-AWS-0088',
          misconfig_resource_type: 'aws_s3_bucket',
          misconfig_resource_name: 'logs',
          misconfig_expected: 'server_side_encryption_configuration set',
          misconfig_actual: 'not set',
        })
      )
    )
    expect(g).toMatchObject({
      kind: 'misconfig',
      resource: 'aws_s3_bucket logs',
      expected: 'server_side_encryption_configuration set',
    })
  })

  it('hides the card for scanner boilerplate', () => {
    const g = fixGuidance(
      toFindingDetail(
        crossSpawn({
          source: 'sast',
          component: undefined,
          vulnerability: undefined,
          recommendation: 'No recommendation provided by scanner.',
        })
      )
    )
    expect(g).toBeNull()
  })
})

// UX-237: a finding someone added by hand is triaged here like any other;
// only findings another module manages (a campaign, a program) are locked.
describe('isTriageLocked', () => {
  it('locks only sources another module manages', () => {
    expect(isTriageLocked('manual')).toBe(false)
    expect(isTriageLocked('sast')).toBe(false)
    expect(isTriageLocked('pentest')).toBe(true)
    expect(isTriageLocked('bug_bounty')).toBe(true)
    expect(isTriageLocked('red_team')).toBe(true)
    expect(isTriageLocked('manual', true)).toBe(true)
  })
})

describe('toFindingDetail and who did each step', () => {
  it('invents no step, and never turns a closer id into a name', () => {
    const d = toFindingDetail(
      crossSpawn({
        resolved_at: '2026-10-02T00:00:00Z',
        resolved_by: '11111111-2222-3333-4444-555555555555',
      })
    )
    expect(d.activities.map((a) => a.type)).toEqual(['created'])
    expect(JSON.stringify(d.activities)).not.toContain('11111111-2222')
    expect(d.resolvedBy).toBe('11111111-2222-3333-4444-555555555555')
  })

  it('takes the reviewer and who triaged from the answer', () => {
    const d = toFindingDetail(
      crossSpawn({
        reviewer: { id: 'u7', name: 'Lan Ng', able: true },
        triaged_by: { id: 'u8', name: 'Ha Le' },
        triaged_at: '2026-01-14T12:00:00Z',
        triage_decision: 'confirmed',
      })
    )
    expect(d.reviewer).toMatchObject({ name: 'Lan Ng' })
    expect(d.triage).toMatchObject({ name: 'Ha Le', decision: 'confirmed' })
  })
})
