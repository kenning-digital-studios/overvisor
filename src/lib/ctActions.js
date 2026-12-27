// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: which of a container's actions are possible, why the others are not, and the sentences its dialogs show
// (section 5 of the order; each is true by its section 1c). Pure functions. The API checks every one of these again.

export const CT_NOT_MANAGED = 'Overvisor does not manage this container'
const LOADING = "Loading the container's configuration…"
const UNREADABLE = "The container's configuration could not be read"
export const CT_PROTECTED = 'Protection is on: turn it off in Options first'

/**
 * Why nothing at all may be changed on this container: its configuration is not known, or it is not managed.
 * @param {{ state: 'loading'|'unreadable'|'ok', data?: any }|null} info lib/ct.js ctDetail
 */
export function ctBlocked(info) {
  if (!info || info.state === 'loading') return LOADING
  if (info.state === 'unreadable') return UNREADABLE
  return info.data?.ct?.managed ? null : CT_NOT_MANAGED
}

/** Why a restore cannot be offered: a configuration that cannot be read is no reason, a restore may be the way to mend it. */
export const ctRestoreBlocked = (info) => (info?.state === 'ok' ? ctBlocked(info) : null)

const TEMPLATE = 'This is a template: clone it to run it'
/**
 * Why an action is not possible now (null: it is). The person's own reason (viewer, no writes) comes after these.
 * @param {string} id @param {{ info: any, status: string, template?: boolean, snapshots?: any[]|null, unread?: boolean }} ct `unread`: Proxmox did not answer for its snapshots
 */
export function ctReason(id, { info, status, template = false, snapshots = null, unread = false }) {
  const blocked = ctBlocked(info)
  if (blocked) return blocked
  const running = status === 'running'
  switch (id) {
    case 'start': return template ? TEMPLATE : running ? 'Already running' : null
    case 'shutdown': case 'stop': return template ? TEMPLATE : running ? null : 'Already stopped'
    case 'reboot': case 'console': return template ? TEMPLATE : running ? null : 'Not running'
    case 'snapshot': return template ? 'A template cannot have snapshots' : null
    case 'clone': return unread && !template ? 'Proxmox does not answer for its snapshots now' : running && !snapshots?.length ? 'A running container clones from a snapshot: take one first, or shut it down' : null
    // phase 4: one-way, and Proxmox makes no template of one that runs or has snapshots
    case 'convert': return template ? 'Already a template' : unread ? 'Proxmox does not answer for its snapshots now' : status !== 'stopped' ? 'Shut it down first' : snapshots?.length ? 'Delete its snapshots first' : null
    case 'delete': return Number(info.data.config?.protection) ? CT_PROTECTED : running ? 'Shut it down first' : null
    default: return null
  }
}

/** Before a move, "N" the time it may take to shut down; the HA manager has its own, which is not known. @param {{ running: boolean, ha?: boolean, seconds?: number|string, node: string }} m */
export const moveText = ({ running, ha = false, seconds, node }) => (running
  ? `Running container: ${ha ? 'The HA manager shuts it down' : `Proxmox shuts it down (up to ${seconds} s)`}, moves it and starts it on ${node}. Containers cannot move live.`
  : 'Stopped container: it moves and stays stopped.')

/**
 * What stops maintenance mode: a container that cannot move. `blockers` are the API's reasons, without a full stop, or one whole sentence.
 * @param {{ name?: string, vmid?: number, blockers: string[] }} g
 */
export function maintenanceBlock({ name, vmid, blockers }) {
  const guest = name ?? `CT ${vmid}`
  const [whole, reasons] = [blockers.filter((b) => /^Its disks/.test(b)), blockers.filter((b) => !/^Its disks/.test(b))]
  const why = [reasons.length ? `${guest} cannot move, because ${reasons.map((r) => r.replace(/\.$/, '')).join('; ')}.` : `${guest} may not be able to move.`, ...whole.map(sentence)].join(' ')
  const snaps = !whole.length && reasons.every((r) => /^Snapshot /.test(r))
  return {
    why: `${why} ${reasons.length ? '' : 'If it cannot, '}Proxmox would shut it down and keep it down for the whole maintenance.`,
    fix: `${snaps ? 'Delete the snapshots, or set' : 'Set'} its HA state to ignored (it then stays on the node and runs).`,
  }
}

/** Wherever a change lets HA move a container. `restart: true` is sent only by a form that shows it. */
export const HA_RESTARTS = 'HA restarts a running container when it moves it.'

export const rollbackText = (snap) => `The container is stopped, rolled back to ${snap} and started again.`

export const cloneText = ({ template, running }) => (template ? 'Linked clone, or full.' : `Full clone.${running ? ' A running container clones from a snapshot: pick one.' : ''}`)

/** The fixed addresses of a container's networks, without the prefix. A clone gets the same ones: Proxmox gives it new MAC addresses only. */
export const fixedAddresses = (config) => Object.entries(config ?? {}).filter(([k, v]) => /^net\d+$/.test(k) && typeof v === 'string')
  .flatMap(([, v]) => v.split(',').map((part) => /^ip6?=(.+)$/.exec(part)?.[1])).filter((ip) => ip && !['dhcp', 'auto', 'manual'].includes(ip)).map((ip) => ip.split('/')[0])

/** What the clone form says about the address; null when there is nothing to say. A clone of a snapshot gets the network of the snapshot, which the page
 * does not know: only its container's present one. */
export function cloneAddressText(config, fromSnapshot) {
  if (fromSnapshot) return 'The clone gets the network settings of the snapshot: check its address before it starts.'
  const ips = fixedAddresses(config)
  return ips.length ? `The clone gets the fixed address${ips.length === 1 ? '' : 'es'} ${ips.join(', ')} too: change ${ips.length === 1 ? 'it' : 'them'} there before it starts.` : null
}

/** "3 containers restart" */
export const restartCount = (n) => `${n} container${n === 1 ? ' restarts' : 's restart'}`

/** A host name as the API takes it: one DNS label. */
export const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/

/** The seconds a shutdown may take, as the API takes them. */
export const secondsOk = (v) => /^\d+$/.test(String(v)) && Number(v) >= 1 && Number(v) <= 3600

/** Is this a backup of a container? By its subtype; by its name where the list has none. @param {{ subtype?: string, volid?: string }|null} b */
export const isCtBackup = (b) => (b?.subtype ? b.subtype === 'lxc' : /vzdump-lxc-|backup\/ct\//.test(b?.volid ?? ''))

const FIX = {
  wrong_state: 'Its state has changed: close this and look again.',
  template: 'Clone it, and use the clone.',
  restart_required: 'It runs now: read again what the move does.',
  full_required: 'Choose a full clone.',
  snapshot_required: 'Pick a snapshot, or shut the container down first.',
  id_taken: 'Choose another ID.',
  id_is_vm: 'Choose another ID.',
  other_guest: 'Restore it to a new container.',
}
const sentence = (t) => (/[.!?…]$/.test(t) ? t : `${t}.`)

/**
 * A refused edit (phase 3). The API's sentence says all of it, also what to do; only the names of the settings that Proxmox refused are
 * beside it. A field's problem comes with a word of the checker's own, which is left out.
 * @param {string} detail @param {any} body
 */
export function ctEditRefusal(detail, body) {
  const said = detail.replace(/\bValue error, /g, '')
  const keys = Object.keys(body?.errors ?? {})
  return keys.length ? `${said}: ${keys.join(', ')}` : said
}

/** What stops a move to `target`, from the API's check: its blockers; the target's own reason where they do not have it. */
export function moveBlockers(pre, target) {
  if (pre?.blockers?.length) return pre.blockers
  const no = pre?.not_allowed_nodes?.[target]
  return no ? [`${target}: ${[].concat(no).filter((x) => typeof x === 'string').join('; ') || 'not allowed'}`] : []
}

// Reasons that neither another node nor deleted snapshots of this container would end (api/app/lxc.py).
const STUCK = /^HA moves .* along|is a (?:directory|device) of the node|could not be read/
/** What to do about a move's blockers: snapshots stop it on every node, the others on this one. Null: nothing we know of. */
export const blockerFix = (texts) => {
  if (texts.some((t) => STUCK.test(t))) return null
  const snaps = texts.filter((t) => /^Snapshot /.test(t)).length
  if (!snaps) return 'Choose another node.'
  return snaps < texts.length ? 'Delete these snapshots and choose another node.' : 'Delete these snapshots first.'
}

/**
 * A refusal in words: what the API says, the reasons it lists (a container that is not managed has several, a move its blockers),
 * and what to do. On the HA routes (`advice` false) the API's sentence is complete: its reasons and what to do are in it, so it stands alone.
 * @param {string} detail the API's own sentence @param {any} body its whole answer
 */
export function ctRefusal(detail, body, { advice = true } = {}) {
  const code = body?.error
  const said = detail.replace(/\s*Send restart: true[^.]*\.?$/, '') // that part is for a program
  if (!advice) return said
  const listed = body?.blockers ?? body?.blocks ?? body?.reasons ?? []
  const texts = (Array.isArray(listed) ? listed : []).map((x) => (typeof x === 'string' ? x : x?.text)).filter(Boolean)
  const fix = code === 'migrate_blocked' ? blockerFix(texts.length ? texts : [said]) : FIX[code]
  const parts = [said, ...texts.filter((t) => !said.includes(t)), fix].filter(Boolean)
  return parts.length > 1 ? parts.map(sentence).join(' ') : said
}

const who = (sid, name, restarts) => {
  const [kind, id] = String(sid).split(':')
  return `${name ? `${name} ` : ''}(${kind === 'ct' ? 'CT' : 'VM'} ${id}${restarts ? ', restarts' : ''})`
}

/**
 * The guests that HA moves along, from the API's check (`along`: Proxmox's own answer, its rules merged, without those on the target
 * already), in words: "crm1 (VM 214), ci1 (CT 312, restarts)"; and the containers among them that run, so restart.
 * @param {Array<{ sid: string, name?: string, running?: boolean }>|undefined} along
 */
export function alongOf(along) {
  const list = along ?? []
  const restarts = (x) => x.sid.startsWith('ct:') && x.running !== false
  return { text: list.map((x) => who(x.sid, x.name, restarts(x))).join(', '), count: list.length, restarting: list.filter(restarts) }
}

/**
 * The restart sentence with the containers that restart, each once: "… This restarts assets1 (CT 311), ci1 (CT 312).". `may`: the change
 * is not a move that was asked for, so HA may move them (now, or when a node comes back): "This may restart …".
 * @param {Array<{ sid: string, name?: string }>} containers @param {{ may?: boolean }} [how]
 */
export function restartsText(containers, { may = false } = {}) {
  const names = [...new Map((containers ?? []).map((c) => [c.sid, who(c.sid, c.name, false)])).values()]
  return names.length ? `${HA_RESTARTS} This ${may ? 'may restart' : 'restarts'} ${names.join(', ')}.` : HA_RESTARTS
}

/** Guests by their HA ids (what HA answered to a move), named from the guest list: "crm1 (VM 210), ci1 (CT 312, restarts)"; and whether a running container is among them. */
export function alongText(sids, guests) {
  const list = (sids ?? []).map((sid) => {
    const g = (guests ?? []).find((x) => x.vmid === Number(String(sid).split(':')[1]))
    // a container that the list does not have may run: the word is there rather than missing
    const restarts = String(sid).startsWith('ct:') && g?.status !== 'stopped'
    return { restarts, text: who(sid, g?.name, restarts) }
  })
  return { text: list.map((x) => x.text).join(', '), restarts: list.some((x) => x.restarts), count: list.length }
}
