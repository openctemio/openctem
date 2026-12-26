import { describe, expect, it } from 'vitest'

import { ApiClientError } from '@/lib/api/error-handler'

import {
  GRANT_PROFILES,
  formatCountdown,
  formatPairingCode,
  grantProfileValue,
  normalizePairingCode,
  isRangesError,
  pairingErrorMessage,
  splitSas,
  stepUpMethodOf,
  validIntegrationName,
} from '../pairing'

describe('pairing helpers', () => {
  it('normalises codes the way the API does', () => {
    expect(normalizePairingCode('k7qm-4ztd')).toBe('K7QM4ZTD')
    expect(normalizePairingCode(' K7QM 4ZTD ')).toBe('K7QM4ZTD')
    expect(normalizePairingCode('O1IL-0000')).toBe('01110000')
    expect(normalizePairingCode('K7QM-4ZT')).toBeNull()
    expect(normalizePairingCode('K7QM-4ZTU')).toBeNull() // U is not in the alphabet
    expect(formatPairingCode('K7QM4ZTD')).toBe('K7QM-4ZTD')
  })

  it('splits the SAS into the number and the words', () => {
    expect(splitSas('512 · tiger · violet · anchor')).toEqual({
      number: '512',
      words: ['tiger', 'violet', 'anchor'],
    })
    expect(splitSas('')).toBeNull()
    expect(splitSas(undefined)).toBeNull()
  })

  it('offers only the selectable profiles, never the legacy broad grant', () => {
    expect(GRANT_PROFILES.map((p) => p.value)).toEqual([
      'internal-network-scanner',
      'easm-external',
      'authenticated-scanner',
      'collector',
      'scan-connector',
      'ci-runner',
      'endpoint-agent',
    ])
  })

  it('names the collector integration', () => {
    expect(grantProfileValue('collector', ' GitHub ')).toBe('collector:github')
    expect(grantProfileValue('collector', '')).toBe('collector')
    expect(grantProfileValue('easm-external', 'x')).toBe('easm-external')
    expect(grantProfileValue('scan-connector', ' tenable_sc ')).toBe('scan-connector:tenable_sc')
    expect(validIntegrationName('github')).toBe(true)
    expect(validIntegrationName('bad name')).toBe(false)
  })

  it('maps errors without telling the cases of a miss apart', () => {
    expect(pairingErrorMessage(new ApiClientError('x', 'NOT_FOUND', 404), 'f')).toMatch(
      /^Code not found or expired\./
    )
    expect(pairingErrorMessage(new ApiClientError('x', 'RATE_LIMIT_EXCEEDED', 429), 'f')).toMatch(
      /too many/i
    )
    expect(pairingErrorMessage(new ApiClientError('x', 'STEP_UP_FAILED', 403), 'f')).toMatch(
      /re-authentication failed/i
    )
    expect(pairingErrorMessage(new Error('boom'), 'fallback')).toBe('fallback')
  })

  it('says why the networks were refused, and passes on any other reason the server gives', () => {
    const ranges = new ApiClientError(
      'The networks must be private ranges (inside 10.0.0.0/8 ...)',
      'INVALID_RANGES',
      400
    )
    expect(pairingErrorMessage(ranges, 'Could not approve the sensor')).toMatch(/private networks/)
    expect(isRangesError(ranges)).toBe(true)
    expect(isRangesError(new ApiClientError('x', 'STEP_UP_FAILED', 403))).toBe(false)
    // A refusal the pairing flow has no words of its own for keeps the
    // server's sentence instead of a bare "could not".
    expect(
      pairingErrorMessage(
        new ApiClientError('The zone limit of this organization is reached.', 'ZONE_LIMIT', 409),
        'Could not approve the sensor'
      )
    ).toBe('The zone limit of this organization is reached.')
  })

  it('defaults an unknown step-up method to the password', () => {
    expect(stepUpMethodOf('totp')).toBe('totp')
    expect(stepUpMethodOf('fresh_sign_in')).toBe('fresh_sign_in')
    expect(stepUpMethodOf(undefined)).toBe('password')
    expect(formatCountdown(125)).toBe('2:05')
  })
})
