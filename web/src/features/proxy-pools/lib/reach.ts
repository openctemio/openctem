import type { ProxyEndpoint, ProxyPool, ScannerAddress } from '../types'

/** True for an IP address that is reached over the internet; false for a name. */
export function isPublicAddress(host: string): boolean {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    )
  }
  // Global unicast is 2000::/3.
  return /^\[?[23][0-9a-f]{3}:/i.test(host)
}

/**
 * A proxy at a public address is more likely one that goes out. Only a hint:
 * a cloud gateway has a public address and leads inside. The other answer is
 * never suggested, because a wrong hint there sends internal scans outside.
 */
export function suggestsInternet(endpoints: Pick<ProxyEndpoint, 'host'>[]): boolean {
  return endpoints.some((e) => isPublicAddress(e.host))
}

/** Sensors use the pool and nobody said where it leads: ask now. */
export function needsReachAnswer(
  pool: Pick<ProxyPool, 'carries_confirmed' | 'assigned_sensors'>
): boolean {
  return !pool.carries_confirmed && pool.assigned_sensors > 0
}

/** What the platform has seen of a pool and a sensor, to answer the question by. */
export function reachFacts(
  pool: Pick<ProxyPool, 'id' | 'endpoints'>,
  sensorId: string,
  addresses: Pick<ScannerAddress, 'address' | 'kind' | 'pool_id' | 'sensor_id'>[]
) {
  const unique = (v: string[]) => [...new Set(v)]
  return {
    proxies: unique(pool.endpoints.map((e) => e.host)),
    exits: unique(
      addresses
        .filter((a) => a.kind === 'proxy_exit' && a.pool_id === pool.id)
        .map((a) => a.address)
    ),
    sensor: unique(
      addresses.filter((a) => a.kind === 'sensor' && a.sensor_id === sensorId).map((a) => a.address)
    ),
  }
}
