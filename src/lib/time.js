// SPDX-License-Identifier: AGPL-3.0-or-later
// Every timestamp the console shows is in the deployment's time zone (site.json `timezone`), never the browser's zone.
import { getSite } from './site'

let made = null
/** The formatters for the site's zone, made once per zone. */
function formats() {
  const timeZone = getSite().timezone
  if (made?.timeZone !== timeZone) {
    made = {
      timeZone,
      full: new Intl.DateTimeFormat('en-US', {
        timeZone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hourCycle: 'h23', timeZoneName: 'short',
      }),
      clock: new Intl.DateTimeFormat('en-US', { timeZone, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }),
      seconds: new Intl.DateTimeFormat('en-US', { timeZone, hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23', timeZoneName: 'short' }),
      zone: new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'short' }),
      short: new Intl.DateTimeFormat('en-US', { timeZone, year: 'numeric', month: 'short', day: 'numeric' }),
      day: new Intl.DateTimeFormat('en-US', { timeZone, weekday: 'short', day: 'numeric' }),
    }
  }
  return made
}

const toDate = (epochSec) => new Date(epochSec * 1000)
const part = (parts, type) => parts.find((p) => p.type === type)?.value

/** epoch seconds -> "2026-10-05 08:06 UTC" */
export function formatTimestamp(epochSec) {
  if (epochSec == null || !Number.isFinite(epochSec)) return '—'
  const p = formats().full.formatToParts(toDate(epochSec))
  return `${part(p, 'year')}-${part(p, 'month')}-${part(p, 'day')} ${part(p, 'hour')}:${part(p, 'minute')} ${part(p, 'timeZoneName')}`
}

/** epoch seconds -> "08:00" */
export const formatClock = (epochSec) => formats().clock.format(toDate(epochSec))

/** epoch seconds -> "14:02:11 UTC"; with its date when that is more than half a day before `now` */
export const formatSince = (epochSec, now) => (epochSec == null || !Number.isFinite(epochSec) ? '—' : now != null && now - epochSec > 43_200 ? formatTimestamp(epochSec) : formats().seconds.format(toDate(epochSec)))

/** epoch seconds -> "Sat 12" */
export const formatDay = (epochSec) => formats().day.format(toDate(epochSec))

/** "UTC", "CET" or "CEST" … for the given instant */
export const zoneAbbr = (epochSec) => part(formats().zone.formatToParts(toDate(epochSec)), 'timeZoneName')

/** epoch seconds -> "14 Nov", or "14 Nov 2025" when that is not the year of `now` */
export function formatDate(epochSec, now) {
  if (epochSec == null || !Number.isFinite(epochSec)) return '—'
  const p = formats().short.formatToParts(toDate(epochSec))
  const year = part(p, 'year')
  const same = now != null && part(formats().short.formatToParts(toDate(now)), 'year') === year
  return `${part(p, 'day')} ${part(p, 'month')}${same ? '' : ` ${year}`}`
}

/** epoch seconds -> "14 Nov 05:00", with the year as formatDate */
export const formatShort = (epochSec, now) => (epochSec == null || !Number.isFinite(epochSec) ? '—' : `${formatDate(epochSec, now)} ${formatClock(epochSec)}`)
