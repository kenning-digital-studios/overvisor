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
      zone: new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'short' }),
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

/** epoch seconds -> "Sat 12" */
export const formatDay = (epochSec) => formats().day.format(toDate(epochSec))

/** "UTC", "CET" or "CEST" … for the given instant */
export const zoneAbbr = (epochSec) => part(formats().zone.formatToParts(toDate(epochSec)), 'timeZoneName')
