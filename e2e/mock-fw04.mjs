// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 4 for e2e/mock-fw03.mjs: the cluster's own rules, `policy_in`, its firewall on and off, what still reaches the nodes and the check after a change,
// answering as api/tests/test_fw04_contract.py says. The doors are e2e/fweval.mjs's; of a cluster with nftables nodes or without a guard they are the fixture's.
// GET /__mock/firewall changes the session:
//   ?enabled=on|off          the cluster's firewall
//   ?serves=node3             that node serves NFS (vers=4.2) to the others   ?migration=insecure
//   ?admins=unset|ok         firewall_guard.admin_sources is not set
//   ?silent=1|0              an address of clusters.json does not answer
//   ?moving=1|0              HA is moving a guest
//   ?watch=<state>|none      the check after the last change is in that state now; without a change before, one of a new rule 0. `undone` really takes it back. Beside the API's states:
//                             begins (undo_waiting before anything was tried), undone-late (a node is still away 30 s later), gone and not-there (`changed` without steps),
//                             not-open and other (`changed`: a door was shut before; somebody else's change shut one), unread (`interrupted`: the doors could not be judged again)
//   ?watch_time=<seconds>    how long a check runs (30)
//   ?fail=state              the way back could not be written down
import { evaluate } from './fweval.mjs'
import { clone, invalid, nul, Refused } from './fw-common.mjs'

const NAME = 'acme-lab'
const DOOR = { console: 'Overvisor to port 8006', admin_web: 'the admins to port 8006', admin_ssh: 'the admins to SSH', peers_web: 'the other nodes to port 8006', peers_ssh: 'the other nodes to SSH', corosync: 'corosync', served: 'the storage that the node serves to the others', peers_migration: 'migrations without encryption',
  outbound: 'what the node sends', overvisor_guest: 'the guest that carries Overvisor' }
const EVERY = 'Nothing was sent: after a change every door must be open on every node.'
const ALREADY = `${EVERY} One is not open now either. Until all are, only a change that opens all of them is let through, and turning the cluster's firewall off.`
const guard = (check, reason, fix) => ({ check, reason, fix })
const NO_ADMINS = guard('guard_not_set', 'The lockout guard is not set up for this cluster: Overvisor does not know where the admins come from.', 'Set firewall_guard.admin_sources for this cluster in clusters.json, then restart the API.')
const SILENT = guard('endpoint_silent', 'These addresses in clusters.json do not answer: 10.20.0.24:8006. Overvisor checks after the change whether all of them still do.', 'Bring the node back, or take the address out of clusters.json and restart the API.')
const MOVING = guard('ha_moving', 'HA is moving vm:214 now.', 'Wait until it has ended and try again.')
export const NO_IFACE = 'a rule of the cluster has no interface here: it would have to exist on every node. Set it in Proxmox'
const HAS_IFACE = 'this rule has an interface, which Overvisor cannot set for the cluster: change it in Proxmox'
const FORWARD = 'this is a forward rule, which Overvisor does not change: change it in Proxmox'
const SUPERSEDED = 'The cluster\'s firewall was turned off meanwhile, so there is nothing to take back.'
const RUNNING = ['running', 'undo_waiting', 'undoing']
const WORDS = { group: 'security group', alias: 'alias', ipset: 'IP set', entry: 'IP set' }
const TWO = ['10.20.0.24:8006 does not answer', 'node4 is offline']
const LOST = ['the cluster is not quorate', 'node3 is offline', 'node4 is offline', 'node5 is offline']
const NODES = ['node1', 'node2', 'node3', 'node4', 'node5']
const at_ = (n) => `10.20.0.2${n.at(-1)}`

const FW = 'In Proxmox, Datacenter, Firewall: '
const STOP = { text: 'On the console of every node: stop its firewall.', command: 'systemctl stop pve-firewall proxmox-firewall' }
const QUORUM = { text: 'If the cluster still has no quorum: on one node only.', command: 'pvecm expected 1' }
const START = { text: 'On the console of every node: start its firewall again.', command: 'systemctl start pve-firewall proxmox-firewall' }
const ENDED = { // state, failed, detail, steps
  gone: ['changed', TWO, 'The change is not there any more, so there is nothing to take back.', []],
  'not-open': ['changed', TWO, 'Before this change not every door was open (the admins to SSH: not open on node1, node2, node3, node4), so Overvisor does not take it back.',
    [STOP, QUORUM, { text: `${FW}find the rule that stops the connection and change it. Do not undo the last change: it opened a door.`, command: null }, START]],
  other: ['changed', ['the admins to port 8006: not open on node1, node2, node3, node4'], 'Taking the change back would not repair that, so Overvisor takes nothing back.',
    [{ ...STOP, text: 'If Proxmox\'s web interface does not answer: on the console of every node, stop its firewall.' }, { text: `${FW}node1, the admins to port 8006: Tcp 8006 from 10.20.9.0 to 10.20.9.15 to 10.20.0.21 is not let through: the cluster's policy_in DROP. Add the rule IN ACCEPT -p tcp -dport 8006 for these sources, or put them into the IP set management.`, command: null },
      { ...START, text: 'If you stopped the firewall: start it again on every node.' }]],
  'undone-late': ['undone', TWO, 'Overvisor has taken the change back. 30 seconds later: node4 is offline.',
    [{ ...STOP, text: 'On the console of every node that is cut off: stop its firewall.' }, { ...START, text: 'Once the cluster is whole, on the same nodes: start it again.' }]],
}

/** A rule as Proxmox's files have it: `rule_text` of app/fwwatch.py. */
const ruleText = (r) => (r.type === 'group' ? `GROUP ${r.action}` : `${r.type.toUpperCase()} ${r.macro ? `${r.macro}(${r.action})` : r.action}${[['i', 'iface'], ['source', 'source'], ['dest', 'dest'], ['p', 'proto'], ['dport', 'dport'], ['sport', 'sport']].map(([o, k]) => (r[k] ? ` -${o} ${r[k]}` : '')).join('')}`)
const named = (r) => `${ruleText(r)}${r.enable ? '' : ' (off)'}`
/** The step in Proxmox: the opposite of a change, `of_rules` and its neighbours there. d: the configuration before it; now: where the rule is, null when that could not be read. */
function handOf(op, at, b, d, now) {
  if (op === 'enable') return 'set Firewall to No in the options'
  if (op === 'cluster_options') return `set Input Policy to ${d.options.policy_in ?? 'its default'}`
  const [kind, verb] = [op.replace('cluster_', ''), op.split('_').at(-1)]
  if (kind.startsWith('rule_')) {
    const old = verb !== 'add' && named((op.startsWith('cluster_') ? d.cluster : d.groupRules[at.group])[at.pos])
    const place = now === null ? '' : `, now rule ${now}`
    return `${op.startsWith('cluster_') ? '' : `Security Group, ${at.group}: `}${{ add: () => `delete the rule ${named(b.rule)}${place}`, edit: () => `make the rule ${named(b.rule)}${place}${place && ','} what it was: ${old}`,
      move: () => `move the rule ${old}${place}${place && ','} back to position ${at.pos}`, delete: () => `add the rule ${old} again; it was rule ${at.pos}` }[verb]()}`
  }
  if (kind.startsWith('entry_')) return `IPSet, ${at.name}: ${verb === 'add' ? 'delete' : verb === 'delete' ? 'add' : 'change'} the entry ${b.cidr}`
  return `${verb === 'add' ? 'delete' : verb === 'delete' ? 'add again' : 'make what it was:'} ${b.name ?? at.name ?? at.group}`
}

/** What the check and the activity list call a change. */
export function whatOf(op, at, b) {
  const [kind, verb] = op.split('_')
  const one = (of, name) => (verb === 'add' ? `a new ${name} of ${of}` : `the ${verb === 'delete' ? 'deletion' : 'change'} of ${name.startsWith('rule') ? '' : 'the '}${name} of ${of}`)
  if (op === 'enable') return 'turning on the cluster\'s firewall'
  if (op === 'cluster_options') return `the change of policy_in to ${b.policy_in ?? 'its default'}`
  const rules = (v, of) => (v === 'move' ? `the move of rule ${at.pos} of ${of} to position ${b.to}` : v === 'add' ? `a new rule 0 of ${of}` : `the ${v === 'delete' ? 'deletion' : 'change'} of rule ${at.pos} of ${of}`)
  if (kind === 'cluster') return rules(op.slice('cluster_rule_'.length), 'the cluster')
  if (kind === 'rule') return rules(verb, `the security group ${at.group}`)
  if (kind === 'entry') return one(`the IP set ${at.name}`, `entry ${b.cidr}`)
  return verb === 'add' ? `the new ${WORDS[kind]} ${b.name}` : `the ${verb === 'delete' ? 'deletion' : 'change'} of the ${WORDS[kind]} ${at.name ?? at.group}`
}

/** @param {any} k what mock-fw03.mjs has: st, base, dc, stateOf (for one configuration of the cluster), blocked, dig, rulesAfter, inbound, own, guestIn, consoleOn, CHANGED */
export function createFw04(k) {
  const s = (S) => (k.st(S).fw04 ??= { admins: true, silent: false, moving: false, watch: null, time: 30, seq: 0 })
  const refuse = (n, more = {}) => { if (n) throw new Refused(409, 'lockout_guard', `${n.reason} ${n.fix}`, { ...n, ...more }) }
  const own = (S) => k.st(S).lab === 'shared'
  const blocked = (S) => k.blocked(S) ?? (s(S).admins ? null : NO_ADMINS)

  /** Every door with this configuration of the cluster; `before`: the one it was changed from. */
  function doors(S, d, enable = d.options.enable, before = null) {
    const lab = k.base(S)
    if (!own(S)) return lab.doors.on.map((r) => (enable || r.check === 'overvisor_guest' ? r : { ...r, verdict: 'pass', by: { level: 'option', option: 'enable', node: null }, detail: 'The cluster\'s firewall is off.' }))
    const of = (x) => { const u = k.stateOf(S, x); return { ...u, guests: u.guests.map((g) => ({ ...g, ...g.row, enabled: k.own(S, g.row.vmid).options.enable ?? false, nics: k.guestIn(S, g.row.vmid).nics })), aliases: x.aliases, options: { enable, policy_in: x.options.policy_in ?? 'DROP', policy_out: 'ACCEPT' }, unread: u.unread } }
    return evaluate(of(d), { facts: lab.firewall.nodes, addresses: Object.fromEntries(NODES.map((n) => [n, at_(n)])), local: '10.20.0.0/24', links: [{ number: 0, port: 5405, addresses: Object.fromEntries(NODES.map((n) => [n, at_(n)])) }],
      console: k.st(S).guard === 'ok' ? ['10.20.0.50'] : [], admins: s(S).admins ? ['10.20.9.0/28'] : [], served: s(S).serves ? { [s(S).serves]: [{ what: `The NFS storage nas3, which ${s(S).serves} serves to ${NODES.filter((n) => n !== s(S).serves).join(', ')}`, ports: [[2049, 2049]], sources: NODES.filter((n) => n !== s(S).serves).map(at_), to: at_(s(S).serves) }] } : {},
      migration: s(S).insecure ? Object.fromEntries(NODES.map((n) => [n, [{ what: `Migrations to ${n} without encryption`, ports: [[60000, 60050]], sources: NODES.filter((o) => o !== n).map(at_), to: at_(n) }]])) : {}, overvisor: () => ({ verdict: 'pass', by: null, detail: 'Overvisor runs on no guest of this cluster.' }) }, before && of(before))
  }
  /** 409 of the evaluator, or the rows. */
  function judged(S, now) {
    const was = k.dc(S)
    const rows = doors(S, now, now.options.enable, was)
    const shut = rows.filter((r) => r.verdict !== 'pass')
    if (!shut.length) return rows
    const [r] = shut
    const fix = doors(S, was).some((x) => x.verdict !== 'pass') ? ALREADY : EVERY
    return refuse(guard(r.check, `${r.node}, ${DOOR[r.check]}: ${r.detail}`, fix), { node: r.node, link: r.link, verdict: r.verdict, by: r.by, doors: shut })
  }
  /** What turning it on makes filter, and who of them accepts nothing new then. */
  function starts(S) {
    const rows = k.stateOf(S).guests.filter((g) => k.own(S, g.row.vmid).options.enable === true && k.guestIn(S, g.row.vmid).nics?.some((n) => n.firewall) !== false)
    return { guests: rows.map((g) => g.row), closes: rows.filter((g) => { const o = k.own(S, g.row.vmid); return k.inbound(o.options, o.rules, k.guestIn(S, g.row.vmid), g.row.node).closed }).map((g) => g.row) }
  }

  // ---- the check after a change ----

  const time = () => Date.now() / 1000
  function settle(S) {
    const w = s(S).watch
    if (w?.state === 'running' && time() >= w.until) Object.assign(w, { state: 'passed', ended: w.until, until: null, detail: 'All nodes answer, and the cluster is whole.' })
    return w
  }
  /** `before`: the configuration to go back to. */
  function begin(S, op, what, before, at = {}, b = null) {
    const t = time()
    const it = b ?? { rule: { type: 'in', action: 'ACCEPT', enable: true, proto: 'tcp', dport: '9090', source: 'dc/office' } }
    const hands = (now) => [STOP, QUORUM, { text: `${FW}${handOf(op, at, it, before, now)}.`, command: null }, START]
    const is = { cluster_rule_add: 0, rule_add: 0, cluster_rule_move: b?.to, rule_move: b?.to }[op] ?? at.pos
    s(S).watch = { id: `watch-${++s(S).seq}`, op, what, state: 'running', failed: [], detail: null, steps: [], started: t, until: t + s(S).time, ended: null, before, hands: { here: hands(is), next: hands(is + 1), unread: hands(null) } }
    return shown(S)
  }
  /** `by_hand`: what a person would do, while the check runs; the rule by its text and where it is at that moment. */
  const shown = (S) => { const w = settle(S); if (!w) return null; const { before: _b, hands, ...out } = w; return { ...out, by_hand: !RUNNING.includes(w.state) ? [] : w.state === 'running' ? hands.here : hands.unread } }
  function stop(S) { const w = settle(S); if (w && RUNNING.includes(w.state)) Object.assign(w, { state: 'superseded', until: null, ended: time(), failed: [], detail: SUPERSEDED, steps: [] }) }
  function put(S, asked) {
    if (asked === 'none') { s(S).watch = null; return }
    if (!settle(S)) begin(S, 'cluster_rule_add', 'a new rule 0 of the cluster', null)
    const w = s(S).watch
    const whole = `After ${w.what}: all nodes answer, and the cluster is whole.`
    if (asked === 'not-there') Object.assign(w, { state: 'changed', failed: [], detail: `All nodes answer, and the cluster is whole. But ${w.what} is not in Proxmox: it was not saved, or somebody has taken it back.`, steps: [], until: null, ended: time() })
    else if (asked === 'unread') Object.assign(w, { state: 'interrupted', failed: [], detail: `${whole} But it could not be read again whether every door is open. Look at the access to the nodes.`, steps: [], until: null, ended: time() })
    else if (Object.hasOwn(ENDED, asked)) { const [state, failed, text, steps] = ENDED[asked]; Object.assign(w, { state, failed, steps, detail: `After ${w.what}: ${failed.join('; ')}. ${text}`, until: null, ended: time() }) } else {
      const state = asked === 'begins' ? 'undo_waiting' : asked
      const running = RUNNING.includes(state)
      const failed = ['running', 'passed', 'superseded', 'interrupted'].includes(state) ? [] : asked === 'undo_waiting' ? LOST : TWO
      const said = `After ${w.what}: ${failed.join('; ')}.`
      Object.assign(w, { state, failed, until: state === 'running' ? time() + s(S).time : null, ended: running ? null : time(), steps: { undo_waiting: w.hands.unread, undo_failed: w.hands.here, changed: w.hands.next }[asked] ?? [], detail: {
        running: null, begins: null, passed: 'All nodes answer, and the cluster is whole.', undoing: null, undone: `${said} Overvisor has taken the change back.`,
        undo_waiting: `${said} The change cannot be taken back while no node with quorum answers. Overvisor tries again for 30 minutes.`,
        undo_failed: `${said} Overvisor tried once to take the change back, and Proxmox refused it: disk full.`, changed: `${said} Somebody has changed the cluster's firewall since, so Overvisor takes nothing back.`,
        superseded: SUPERSEDED, interrupted: `The API stood still while it checked ${w.what}. Look at the nodes: nothing was taken back.` }[asked] })
    }
    if (w.state === 'undone' && w.before) k.put(S, w.before)
  }
  /** Before every change but turning the firewall off. */
  function free(S) {
    const w = settle(S)
    if (w && RUNNING.includes(w.state)) throw new Refused(409, 'watch_running', `Overvisor is still checking the change before this one (${w.what}). Wait until it has ended, or turn the cluster's firewall off.`)
  }

  // ---- the changes ----

  function planned(S, op, b, at) {
    const d = k.dc(S)
    const now = clone(d)
    const digests = k.dig(S, d)
    const seen = (part) => { if (nul(digests[part]) !== nul(b.digest)) throw new Refused(409, 'changed', k.CHANGED) }
    if (op === 'cluster_options') {
      seen('options')
      if (nul(d.options.policy_in) === b.policy_in) throw invalid({ policy_in: b.policy_in ? `is ${b.policy_in} already` : 'is not set' })
      now.options.policy_in = b.policy_in
      return now
    }
    if (op === 'enable') {
      seen('options')
      if (d.options.enable === b.enable) throw invalid({ enable: `the cluster's firewall is ${b.enable ? 'on' : 'off'} already` })
      now.options.enable = b.enable
      return now
    }
    seen('rules')
    const verb = op.slice('cluster_rule_'.length)
    now.cluster = k.rulesAfter(S, d.cluster, verb, b, at, (row) => {
      if (!['in', 'out', 'group'].includes(row.type)) throw invalid({ type: FORWARD })
      if (row.iface) throw invalid({ iface: HAS_IFACE })
    }, (r) => { if (r.type === 'group' && !d.groups.some((g) => g.group === r.action)) throw invalid({ action: 'there is no security group of that name' }) })
    return now
  }

  return {
    is: (op) => op.startsWith('cluster_') || op === 'enable',
    /** For a change of an object that a rule of the cluster or of a node, or Proxmox itself, uses. */
    ready(S) { refuse(s(S).admins ? null : NO_ADMINS); refuse(s(S).silent && k.dc(S).options.enable ? SILENT : null) },
    admins: (S) => s(S).admins,
    noAdmins: (S) => (s(S).admins ? null : NO_ADMINS),
    free, judged, begin,
    state(S) { if (k.st(S).fail === 'state') return { status: 500, body: { error: 'state_failed', detail: 'The way back could not be written down, so nothing was sent to Proxmox.' } }; return null },
    decide(S, op, b, at) {
      const off = op === 'enable' && !b.enable
      if (!off) { refuse(blocked(S)); refuse(s(S).silent && (op === 'enable' || k.dc(S).options.enable) ? SILENT : null); free(S) }
      const now = planned(S, op, b, at)
      if (op === 'enable' && b.enable) refuse(s(S).moving ? MOVING : null)
      // turning it off needs nothing but the nodes' names, so the API does not ask for the links or for Overvisor's guest
      const rows = off ? doors(S, now).map((r) => (r.check === 'corosync' ? { ...r, link: null } : r.check === 'overvisor_guest' ? { ...r, verdict: 'unknown', by: null, detail: 'It is not known which guest carries Overvisor. Set firewall_guard.console_guest for this cluster in clusters.json.' } : r)) : judged(S, now)
      const who = op === 'enable' && b.enable ? starts(S) : { guests: [], closes: [] }
      const before = k.dc(S)
      return { ownName: op === 'enable' ? NAME : undefined, facts: { ...who, doors: rows }, watched: true, arms: !off && (op === 'enable' || before.options.enable), apply: () => k.put(S, now),
        // no node loads a change while the cluster's firewall is off before it and after it, so there is nothing to check
        begin: () => (off ? (stop(S), null) : op !== 'enable' && !before.options.enable ? null : begin(S, op, whatOf(op, at, b), before, at, b)) }
    },
    /** GET /firewall/doors */
    doors(S) {
      const d = k.dc(S)
      const why = blocked(S)
      return { name: NAME, enabled: d.options.enable, digest: k.dig(S, d).options, writable: !why, write_blocked: why, live: doors(S, d), on: doors(S, d, true), starts: starts(S), watch: shown(S), errors: k.errors(S) }
    },
    watch: (S) => ({ watch: shown(S) }),
    hook(S, q) {
      const x = s(S)
      if (q.has('enabled')) { const d = clone(k.dc(S)); d.options.enable = q.get('enabled') === 'on'; k.put(S, d) }
      if (q.has('serves')) x.serves = q.get('serves')
      if (q.has('migration')) x.insecure = q.get('migration') === 'insecure'
      if (q.has('admins')) x.admins = q.get('admins') !== 'unset'
      if (q.has('silent')) x.silent = q.get('silent') === '1'
      if (q.has('moving')) x.moving = q.get('moving') === '1'
      if (q.has('watch_time')) x.time = Number(q.get('watch_time'))
      if (q.has('watch')) put(S, q.get('watch'))
    },
  }
}
