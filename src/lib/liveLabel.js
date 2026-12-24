// SPDX-License-Identifier: AGPL-3.0-or-later
// Wording for the live connection label (components/LiveLabel.jsx).
import { currentCluster } from './cluster'
import { formatTimestamp } from './time'

/** Never more than two digits, so that the label keeps its width in the top bar. */
const ageText = (s) => (s < 100 ? `${s}s ago` : s < 99.5 * 60 ? `${Math.round(s / 60)}m ago` : '99m+ ago')

/**
 * Text, tone and tooltip for a live status at time `now` (epoch seconds). Pure, so it is unit-tested.
 * `reason` (UI-03 review F1): for a state that is not plain "Live", why and what to do, shown as visible text next to
 * the pill (never only in its tooltip).
 */
export function describeLive({ state, fetchedAt, message }, now) {
  const age = fetchedAt != null ? ageText(Math.max(0, Math.round(now - fetchedAt))) : null
  const when = fetchedAt != null ? ` Last data from Proxmox: ${formatTimestamp(fetchedAt)}.` : ''
  switch (state) {
    case 'live':
      return { text: age ? `Live · ${age}` : 'Live', lead: 'Live', age, tone: 'live', tip: `Read-only live data from cluster ${currentCluster() ?? ''}, refreshed every 10 s while this tab is open.${when}` }
    case 'stale':
      return { text: age ? `Stale · ${age}` : 'Stale', lead: 'Stale', age, tone: 'amber', tip: `The cluster is not answering. This is the last data overvisor-api has (kept for up to 60 s).${when}`,
        reason: 'The cluster is not answering: this is the last data overvisor-api has. It retries on its own; if this stays, check the Proxmox nodes.' }
    case 'unreachable':
      return { text: 'Cluster unreachable', tone: 'red', tip: `No Proxmox node answers and there is no recent data. The page keeps what it last showed and retries.${when}`,
        reason: 'No Proxmox node answers. The page keeps what it last showed and retries; check that the nodes are up and reachable from overvisor-api.' }
    case 'unauthorized':
      return { text: 'Not authorised', tone: 'red', tip: `${message ?? 'Proxmox refused the read-only token'}. The token may be wrong or revoked.`,
        reason: `${message ?? 'Proxmox refused the read-only token'}. The token may be wrong or revoked: check overvisor-api's Proxmox token.` }
    case 'signed_out':
      return { text: 'Signed out', tone: 'amber', tip: 'Your sign-in has ended. Reload the page to sign in again.', reason: 'Your sign-in has ended.' }
    case 'error':
      return { text: 'Error', tone: 'red', tip: `${message ?? 'Could not load live data'}. Retrying.`,
        reason: `${message ?? 'Could not load live data'}. Retrying; if this stays, check that overvisor-api is running.` }
    default:
      return { text: 'Connecting…', tone: 'neutral', tip: 'Waiting for the first answer from overvisor-api.' }
  }
}
