import { appLocale } from '@/lib/app-locale'

const UTC = ['UTC', 'Etc/UTC', 'GMT', 'Etc/GMT']

/**
 * A time zone as people say it: "UTC", or its offset today ("GMT+7"). A zone
 * the browser does not know is shown as it is.
 */
export function zoneName(zone: string): string {
  if (UTC.includes(zone)) return 'UTC'
  try {
    const parts = new Intl.DateTimeFormat(appLocale(), {
      timeZone: zone,
      timeZoneName: 'shortOffset',
    }).formatToParts(new Date())
    const offset = parts.find((p) => p.type === 'timeZoneName')?.value ?? zone
    return offset === 'GMT' ? 'UTC' : offset
  } catch {
    return zone
  }
}
