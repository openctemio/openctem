import { appLocale } from '@/lib/app-locale'

/**
 * A time zone by its name in the reader's language ("Indochina Time"), not by
 * its identifier. An identifier the browser does not know is shown as it is.
 */
export function zoneName(zone: string, locale: string = appLocale()): string {
  try {
    const parts = new Intl.DateTimeFormat(locale, {
      timeZone: zone,
      // The generic name of UTC is "GMT"; the long one says what it is.
      timeZoneName: zone === 'UTC' ? 'long' : 'longGeneric',
    }).formatToParts(new Date())
    return parts.find((p) => p.type === 'timeZoneName')?.value ?? zone
  } catch {
    return zone
  }
}
