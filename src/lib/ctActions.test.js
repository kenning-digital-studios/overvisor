// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 2: why a container's action is not possible, the sentences of its dialogs, and the words for its tasks.
import { describe, expect, it } from 'vitest'
import { actionResults, buildIndex, panelResults } from '../components/CommandPalette'
import { guestText } from '../components/Alerts'
import { BULK, bulkPlan } from '../components/BulkActions'
import { CT_NOT_MANAGED, HOSTNAME_RE, alongOf, alongText, blockerFix, cloneAddressText, cloneText, ctBlocked, ctReason, CT_PROTECTED, ctRefusal, ctRestoreBlocked, isCtBackup, moveText, restartCount, restartsText, rollbackText, secondsOk } from './ctActions'
import { maintenanceBlocks, maintenanceSummary, onMaintenanceText } from './nodeGuests'
import { EMPTY, reduce, wordOf } from './tasks'

const info = (managed = true, config = {}) => ({ state: 'ok', data: { ct: { managed }, config } })
const why = (id, over = {}) => ctReason(id, { info: info(), status: 'running', snapshots: [], ...over })
const ALL = ['start', 'shutdown', 'reboot', 'stop', 'console', 'migrate', 'snapshot', 'rollback', 'snapshot-delete', 'backup', 'clone', 'delete']

describe('why an action is not possible', () => {
  it('nothing without a known configuration, nothing on a container that is not managed', () => {
    for (const id of ALL) {
      expect(why(id, { info: { state: 'loading' } })).toMatch(/^Loading/)
      expect(why(id, { info: null })).toMatch(/^Loading/)
      expect(why(id, { info: { state: 'unreadable' } })).toBe("The container's configuration could not be read")
      expect(why(id, { info: info(false) })).toBe(CT_NOT_MANAGED)
      expect(why(id, { info: { state: 'ok', data: { config: {} } } })).toBe(CT_NOT_MANAGED) // no `ct` block: never "managed"
    }
    expect([ctBlocked(info()), ctRestoreBlocked(info(false)), ctRestoreBlocked({ state: 'unreadable' })]).toEqual([null, CT_NOT_MANAGED, null])
  })
  it('by state', () => {
    const possible = (over) => ALL.filter((id) => !why(id, over))
    expect(possible({ snapshots: [{ name: 'a' }] })).toEqual(['shutdown', 'reboot', 'stop', 'console', 'migrate', 'snapshot', 'rollback', 'snapshot-delete', 'backup', 'clone'])
    expect(possible({ status: 'stopped' })).toEqual(['start', 'migrate', 'snapshot', 'rollback', 'snapshot-delete', 'backup', 'clone', 'delete'])
    expect(possible({ status: 'stopped', template: true })).toEqual(['migrate', 'rollback', 'snapshot-delete', 'backup', 'clone', 'delete'])
    expect(why('clone')).toMatch(/clones from a snapshot/)
    expect(['running', 'stopped'].map((status) => why('clone', { status, unread: true }))).toEqual(Array(2).fill('Proxmox does not answer for its snapshots now'))
    expect(why('delete')).toBe('Shut it down first')
    expect(why('delete', { status: 'stopped', info: info(true, { protection: 1 }) })).toMatch(/^Protection is on/)
    expect(why('delete', { status: 'stopped', info: info(true, { protection: 0 }) })).toBeNull()
  })
})

it('the sentences of the order, word for word', () => {
  expect(moveText({ running: true, seconds: 180, node: 'node2' })).toBe('Running container: Proxmox shuts it down (up to 180 s), moves it and starts it on node2. Containers cannot move live.')
  expect(moveText({ running: true, ha: true, seconds: 60, node: 'node2' })).toBe('Running container: The HA manager shuts it down, moves it and starts it on node2. Containers cannot move live.')
  expect(moveText({ running: false, seconds: 180, node: 'node2' })).toBe('Stopped container: it moves and stays stopped.')
  expect(rollbackText('clean')).toBe('The container is stopped, rolled back to clean and started again.')
  expect([cloneText({ template: true }), cloneText({}), cloneText({ running: true })]).toEqual(['Linked clone, or full.', 'Full clone.', 'Full clone. A running container clones from a snapshot: pick one.'])
  expect([restartCount(1), restartCount(3)]).toEqual(['1 container restarts', '3 containers restart'])
})

it('inputs as the API takes them', () => {
  expect(['web', 'ci1-clone', 'a', 'A9'].every((x) => HOSTNAME_RE.test(x))).toBe(true)
  expect(['', '-a', 'a-', 'a.b', 'a_b', 'x'.repeat(64)].some((x) => HOSTNAME_RE.test(x))).toBe(false)
  expect(['1', '180', '3600'].every(secondsOk)).toBe(true)
  expect(['', '0', '3601', '1.5', 'x'].some(secondsOk)).toBe(false)
  expect(isCtBackup({ subtype: 'lxc' })).toBe(true)
  expect(isCtBackup({ subtype: 'qemu', volid: 'b:backup/ct/1/x' })).toBe(false)
  expect(['b:backup/ct/312/x', 'l:backup/vzdump-lxc-312-x.tar.zst', 'b:backup/vm/218/x', null].map((v) => isCtBackup(v && { volid: v }))).toEqual([true, true, false, false])
})

it('every refusal code of the contract says why and what to do; others stay as the API says them', () => {
  for (const code of ['wrong_state', 'template', 'restart_required', 'migrate_blocked', 'full_required', 'snapshot_required', 'id_taken', 'id_is_vm', 'other_guest']) {
    const t = ctRefusal('The reason', { error: code })
    expect(t, code).toMatch(/^The reason\. [A-Z].+\.$/)
  }
  // what to do is in this one already (phase 3)
  expect(ctRefusal(CT_PROTECTED, { error: 'protected' })).toBe('Protection is on: turn it off in Options first')
  expect(ctRefusal('The reason', { error: 'not_managed' })).toBe('The reason') // the API's reasons say what to change and where
  expect(ctRefusal('The task list is down', { error: 'pve' })).toBe('The task list is down')
  expect(ctRefusal('It cannot move', { error: 'migrate_blocked', blockers: ['Snapshot a on scratch: no.'] })).toBe('It cannot move. Snapshot a on scratch: no. Delete these snapshots first.')
  expect(blockerFix(['A bind mount'])).toBe('Choose another node.')
  expect(blockerFix(['Snapshot a on scratch: no.'])).toBe('Delete these snapshots first.')
  expect(blockerFix(['Snapshot a on scratch: no.', 'node2: storage scratch is not available there'])).toBe('Delete these snapshots and choose another node.')
})

it('the word for a task\'s guest: by its type, else by the guest list', () => {
  const guests = [{ vmid: 312, type: 'lxc' }, { vmid: 218, type: 'qemu' }]
  expect([['vzstart', '999'], ['qmstart', '312'], ['vzdump', '312'], ['vzdump', '218'], ['hamigrate', '312'], ['hamigrate', '999']].map(([type, id]) => wordOf({ type, id }, guests)))
    .toEqual(['CT', 'VM', 'CT', 'VM', 'CT', 'Guest'])
})

it('an HA move of a container is followed through its vz tasks', () => {
  const upid = 'UPID:node4:00001001:00003001:00000064:hamigrate:311:overvisor-ops@pve!console:'
  let s = reduce(EMPTY, { type: 'started', upid, node: 'node4', label: 'Migrate assets1 to node2', target: 'assets1 from node4' })
  s = reduce(s, { type: 'status', task: { upid, node: 'node4', status: 'stopped', exitstatus: 'OK' } })
  const move = { upid: 'UPID:node4:00001002:00003002:00000066:vzmigrate:311:root@pam:', node: 'node4', type: 'vzmigrate', id: '311', starttime: 102 }
  s = reduce(s, { type: 'list', now: 103, tasks: [move] })
  expect(s.byUpid[upid]).toMatchObject({ phase: 'running', follow: { note: 'Migrate on node4 running' } })
  const failed = reduce(s, { type: 'cluster', now: 110, haStatus: [{ type: 'service', sid: 'ct:311', state: 'error', node: 'node4' }], resources: [{ vmid: 311, status: 'stopped', node: 'node4' }] })
  expect(failed.byUpid[upid].exitstatus).toMatch(/^HA reports an error for ct:311/)
  s = reduce(s, { type: 'list', now: 120, tasks: [{ ...move, status: 'OK', endtime: 118 }] })
  s = reduce(s, { type: 'cluster', now: 121, haStatus: [{ type: 'service', sid: 'ct:311', state: 'started', node: 'node2' }], resources: [{ vmid: 311, status: 'running', node: 'node2' }] })
  expect(s.byUpid[upid]).toMatchObject({ phase: 'ok', follow: { moved: 'node2' } })
})

it('maintenance: who restarts, who stays and why', () => {
  const row = (name, over, om = { kind: 'moves', targets: ['node2', 'node4'] }) => ({ vmid: 1, name, type: 'lxc', status: 'running', ha: {}, on_maintenance: om, ...over })
  const text = 'Snapshot clean on scratch: Proxmox cannot move a container with snapshots on this storage.'
  const rows = [row('crm1', { type: 'qemu' }), row('a1', { restart: true }), row('a2', { restart: true }), row('ci1', { restart: true, blocker: text })]
  expect(rows.map((g) => onMaintenanceText(g.on_maintenance, g))).toEqual(['moves to node2 or node4', 'moves to node2 or node4, restarts', 'moves to node2 or node4, restarts', `cannot move, because ${text}`])
  expect(maintenanceSummary(rows)).toEqual(['3 HA guests move (to node2 or node4)', '2 containers restart'])
  // who stops the whole switch, why, and what to do: the order's sentence (section 5, second note, 4)
  expect(maintenanceBlocks(rows)).toEqual([{ sid: 'ct:1', why: `ci1 cannot move, because ${text} Proxmox would shut it down and keep it down for the whole maintenance.`,
    fix: 'Delete the snapshots, or set its HA state to ignored (it then stays on the node and runs).' }])
  // the same facts inside on_maintenance, as a list
  expect(maintenanceBlocks([row('ci1', {}, { kind: 'moves', targets: ['node2'], restart: true, blockers: [text] })])[0].why).toContain(`ci1 cannot move, because ${text}`)
  // as api/app/nodes.py has it: kind "blocked", the reasons without a full stop; other reasons than snapshots are not ended by deleting them
  const [mixed, unread] = maintenanceBlocks([row('a', {}, { kind: 'blocked', blockers: ['mp5 is a directory of the node that is not shared: Proxmox cannot move the container', 'Snapshot x on scratch: no'] }),
    row('b', {}, { kind: 'blocked', blockers: ['Its disks and snapshots could not be read, so Overvisor cannot say whether it can move'] })])
  expect(mixed.why).toMatch(/^a cannot move, because mp5 is .* container; Snapshot x on scratch: no\. Proxmox would/)
  expect(mixed.fix).toBe('Set its HA state to ignored (it then stays on the node and runs).')
  expect(unread.why).not.toContain('because')
  // nodes.py blocked_text: whether it can move is not known, so what Proxmox would do is said with "if"
  expect(unread.why).toBe('b may not be able to move. Its disks and snapshots could not be read, so Overvisor cannot say whether it can move. If it cannot, Proxmox would shut it down and keep it down for the whole maintenance.')
  expect(mixed.why).not.toContain('If it cannot')
  expect(onMaintenanceText({ kind: 'blocked' }, { blockers: ['Its disks could not be read'] })).toBe('may not be able to move: Its disks could not be read')
})

describe('refusals as api/app/lxc.py words them', () => {
  const SNAP = 'Snapshot x on scratch: Proxmox cannot move a container with snapshots on this storage. It would shut the container down, fail and start it again.'
  const NODE = 'node3: storage scratch is not available there'
  // may_move: detail = "; ".join(blockers), and the node's own blocker comes first
  it('a move with two blockers gets the advice for both', () => {
    const blockers = [NODE, SNAP]
    expect(ctRefusal(blockers.join('; '), { error: 'migrate_blocked', detail: blockers.join('; '), blockers })).toContain('Delete these snapshots and choose another node.')
  })
  // check_backup's and backup_config's answers: what a backup holds cannot be changed in Proxmox
  it('a backup that is refused is not to be "changed in Proxmox"', () => {
    const blocks = [{ code: 'privileged', key: null, text: 'Privileged container.', pending: false }]
    expect(ctRefusal('Overvisor does not restore this backup. Privileged container.', { error: 'not_managed', blocks })).not.toContain('Change it in Proxmox, then try again')
  })
  it('no advice where it would be wrong: a mount, a guest that moves along, an HA route', () => {
    expect(blockerFix(['mp5 is a directory of the node that is not shared: Proxmox cannot move the container', SNAP])).toBeNull()
    expect(blockerFix([`HA moves ci1 along, and it cannot move: ${SNAP}`])).toBeNull()
    expect(ctRefusal('ci1 cannot move. Leave it out of the rule.', { error: 'migrate_blocked', blockers: [SNAP.slice(0, 20)] }, { advice: false })).not.toContain('Choose another node')
  })
  // the review's proof for finding B
  it("a rule refused for two reasons: each reason once (api/app/ha.py check_rule_containers' detail is complete)", () => {
    const [a, b] = ['the storage scratch, which holds a volume of it, is not on node2, where HA may move it', 'Snapshot x on scratch: Proxmox cannot move a container with snapshots on this storage']
    const detail = `ci1: ${a}; ${b}. HA could not move it; leave it out of the rule`
    expect(ctRefusal(detail, { error: 'migrate_blocked', detail, blockers: [`ci1: ${a}`, `ci1: ${b}`], sids: ['ct:312'] }, { advice: false })).toBe(detail)
  })
  it('the word for programs in the refusal of a restart is not shown', () => {
    expect(ctRefusal('Proxmox shuts it down. Send restart: true to accept that', { error: 'restart_required' })).not.toContain('restart: true')
  })
})

it('who moved along with a guest, by the ids HA answers with', () => {
  const guests = [{ vmid: 210, name: 'erp1', type: 'qemu', status: 'running' }, { vmid: 312, name: 'ci1', type: 'lxc', status: 'running' }, { vmid: 313, name: 'wiki1', type: 'lxc', status: 'stopped' }]
  expect(alongText(['vm:210', 'ct:312', 'ct:313'], guests)).toEqual({ text: 'erp1 (VM 210), ci1 (CT 312, restarts), wiki1 (CT 313)', restarts: true, count: 3 })
  expect(alongText(['ct:999'], guests)).toMatchObject({ text: '(CT 999, restarts)', restarts: true })
})

describe('who moves along, from the API\'s check', () => {
  // the review's proof for finding A: connected positive rules are one. Proxmox merges them, the API passes it on (`along`), and nothing is worked out here
  it('guests that move along: connected positive rules are one (Proxmox and api/app/pveha.py merge them)', () => {
    const along = alongOf([{ sid: 'ct:312', name: 'ci1', running: true }, { sid: 'vm:214', name: 'crm1', running: true }])
    expect(along.text).toContain('crm1 (VM 214)')
    expect(along.text).toContain('ci1 (CT 312, restarts)')
    expect(along).toMatchObject({ count: 2, restarting: [{ sid: 'ct:312' }] })
  })
  it('a stopped container does not restart; one of which it is not known does; nobody goes along', () => {
    expect(alongOf([{ sid: 'ct:313', name: 'wiki1', running: false }])).toEqual({ text: 'wiki1 (CT 313)', count: 1, restarting: [] })
    expect(alongOf([{ sid: 'ct:313', name: 'wiki1' }]).restarting).toHaveLength(1)
    expect([alongOf([]), alongOf(undefined)]).toEqual(Array(2).fill({ text: '', count: 0, restarting: [] }))
  })
  it('the restart sentence names every container that restarts, once', () => {
    const [a, b] = [{ sid: 'ct:311', name: 'assets1' }, { sid: 'ct:312', name: 'ci1' }]
    expect(restartsText([a, b, b])).toBe('HA restarts a running container when it moves it. This restarts assets1 (CT 311), ci1 (CT 312).')
    expect(restartsText([a, b, b], { may: true })).toBe('HA restarts a running container when it moves it. This may restart assets1 (CT 311), ci1 (CT 312).')
    expect(restartsText([])).toBe('HA restarts a running container when it moves it.')
  })
})

it('an alert names a container as one', () => {
  const t = (vmid) => guestText({ vmid, node: 'node1', name: 'x' }, [{ vmid: 312, type: 'lxc' }, { vmid: 218, type: 'qemu' }])
  expect([t(312), t(218)]).toEqual(['x (CT 312, node1)', 'x (VM 218, node1)'])
  expect(guestText({ vmid: 312, node: 'node1' }, [{ vmid: 312, type: 'lxc' }])).toBe('CT 312 (CT 312, node1)')
})

it('bulk actions and the palette: containers with what they have', () => {
  const guests = [{ vmid: 312, name: 'ci1', node: 'node1', type: 'lxc', status: 'running' }, { vmid: 314, name: 'debian-13-ct', node: 'node1', type: 'lxc', status: 'stopped', template: 1 }]
  const plan = bulkPlan(BULK.find((a) => a.id === 'shutdown'), guests)
  expect([plan.go.map((g) => g.vmid), plan.skip.map((s) => s.g.vmid)]).toEqual([[312], [314]])
  const index = buildIndex({ guests, nodes: [] })
  const act = (q) => actionResults(index, q).map((r) => r.to)
  expect([act('stop ci1'), act('migrate ci1'), act('reset ci1'), act('suspend ci1'), act('start debian')]).toEqual([['/guests/312?do=stop'], ['/guests/312?do=migrate'], [], [], []])
  expect(panelResults(index, 'clone debian').map((r) => r.to)).toEqual(['/guests/314?panel=clone'])
  const panel = (q) => panelResults(index, q).map((r) => r.to)
  expect(['edit cpu ci1', 'edit dns ci1', 'add mount point ci1'].map(panel)).toEqual([['/guests/312?panel=cpu'], ['/guests/312?panel=dns'], ['/guests/312?panel=add-disk']])
  expect(['edit cdrom ci1', 'add disk ci1', 'edit dns erp1', 'edit cpu debian'].map(panel)).toEqual([[], [], [], []])
})

describe('phase 4: to a template', () => {
  it('stopped, managed, no snapshots, not a template; each reason says what to do', () => {
    const at = (over) => why('convert', { status: 'stopped', ...over })
    expect(at({})).toBeNull()
    expect([at({ status: 'running' }), at({ snapshots: [{ name: 'x' }] }), at({ template: true }), at({ unread: true })])
      .toEqual(['Shut it down first', 'Delete its snapshots first', 'Already a template', 'Proxmox does not answer for its snapshots now'])
    expect(at({ info: { state: 'ok', data: { config: {}, ct: { managed: false } } } })).toBe(CT_NOT_MANAGED)
  })
})

it('a clone keeps the fixed addresses, and the form says so', () => {
  const net = (rest) => `name=eth0,bridge=vmbr0,hwaddr=BC:24:11:6E:AE:13,${rest},type=veth`
  const fixed = { net0: net('gw=10.20.0.1,ip=10.20.0.81/24') }
  expect(cloneAddressText(fixed)).toBe('The clone gets the fixed address 10.20.0.81 too: change it there before it starts.')
  expect(cloneAddressText({ net0: net('ip=10.20.0.81/24,ip6=fd00::81/64'), net1: net('ip=dhcp'), net2: net('ip=10.20.0.82/24') }))
    .toBe('The clone gets the fixed addresses 10.20.0.81, fd00::81, 10.20.0.82 too: change them there before it starts.')
  // a snapshot can have another network than the container has now, so no address is named, whatever the present one is
  for (const c of [fixed, { net0: net('ip=dhcp') }, null]) expect(cloneAddressText(c, true)).toBe('The clone gets the network settings of the snapshot: check its address before it starts.')
  for (const c of [null, {}, { net0: net('ip=dhcp,ip6=auto') }, { net0: net('ip=manual') }, { nameserver: '10.20.0.60' }]) expect(cloneAddressText(c)).toBeNull()
})
