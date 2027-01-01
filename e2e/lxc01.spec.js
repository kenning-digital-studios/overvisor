// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 1: the container page: every tab of the five example containers (fixtures/lxc-01-synthetic), the
// states, light, dark and narrow; the places that say CT; and that a VM's page has what it had. What phase 2 made
// possible is in lxc01-actions.spec.js; here is what stays shut: a container that is not managed, and what a container does not have.
import AxeBuilder from '@axe-core/playwright'
import { CT_PANELS, ctPanelReason } from '../src/lib/ct'
import { CT_EDITORS, CT_TEMPLATE } from '../src/lib/ctEdit'
import { ACTIONS } from '../src/lib/vm'
import { PANEL_IDS } from '../src/lib/vmMenus'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 900 }, reducedMotion: 'reduce' })

const NOT_MANAGED = 'Overvisor does not manage this container'
const TABS = ['', '/resources', '/snapshots', '/backups', '/firewall', '/activity']
const CTS = [
  { id: 311, name: 'assets1', node: 'node4', status: 'Running', chips: ['Unprivileged'], ha: 'HA: started', ip: '10.20.0.81', os: 'Debian', boot: 'Yes', prot: 'Off', snaps: '0' },
  { id: 312, name: 'ci1', node: 'node1', status: 'Running', chips: ['Unprivileged', 'Nesting'], ha: 'Not HA-managed', ip: '10.20.0.82', os: 'Debian', boot: 'Yes', prot: 'Off', snaps: '2' },
  { id: 313, name: 'wiki1', node: 'node1', status: 'Stopped', chips: ['Unprivileged'], ha: 'Not HA-managed', ip: null, os: 'Alpine', boot: 'No', prot: 'Off', snaps: '0' },
  { id: 314, name: 'debian-13-ct', node: 'node1', status: 'Stopped', chips: ['Unprivileged', 'Template'], ha: 'Not HA-managed', ip: null, os: 'Debian', boot: 'No', prot: 'Off', snaps: '0' },
  { id: 315, name: 'media1', node: 'node1', status: 'Running', chips: ['Privileged', 'Not managed'], ha: 'Not HA-managed', ip: '10.20.0.85', os: 'Debian', boot: 'Yes', prot: 'On', snaps: '0' },
]
// the live tests each have a session of their own: live.spec.js reads the calls of the one without
const own = async ({ page, baseURL }) => { if (baseURL === LIVE) await page.request.get('/__mock/session?role=admin') }
test.beforeEach(own)
const main = (page) => page.locator('main')
const header = (page) => page.locator('main header').first()
const row = (page, id) => page.getByTestId('ct-table').getByTestId(`hw-row-${id}`)
const answer = (page, path, status, body) => page.route(new RegExp(`${path}(\\?.*)?$`), (r) => r.fulfill({ status, json: body }))
const palette = async (page, name) => {
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox').last().fill(name)
  await page.keyboard.press('Enter')
}
/** The text a screen reader adds to an item or a button: its aria-describedby. */
const described = (item) => item.evaluate((e) => (e.getAttribute('aria-describedby') ?? '').split(' ').map((i) => document.getElementById(i)?.textContent ?? '').join(' '))

for (const c of CTS) {
  test(`${c.name} (${c.id}): the header and every tab`, async ({ page }) => {
    await page.goto(`/guests/${c.id}`)
    await expect(page.getByTestId('ct-id')).toHaveText(`CT ${c.id}`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(c.name)
    await expect(page.locator('[data-testid^="ct-chip-"]')).toHaveText(c.chips)
    await expect(page.getByTestId('vm-ha')).toHaveText(c.ha)
    await expect(header(page)).toContainText(c.status)
    await expect(page.getByRole('navigation', { name: 'Container sections' }).getByRole('link')).toHaveText([/^Overview/, /^Resources/, /^Snapshots/, /^Backups/, /^Firewall/, /^Activity/])
    // Overview
    if (c.ip) await expect(main(page)).toContainText(c.ip)
    else await expect(main(page)).toContainText(c.id === 314 ? 'template' : 'container not running')
    await expect(page.getByTestId('fact-os')).toContainText(c.os)
    await expect(page.getByTestId('fact-arch')).toContainText('amd64')
    await expect(page.getByTestId('fact-onboot')).toContainText(c.boot)
    await expect(page.getByTestId('fact-protection')).toContainText(c.prot)
    await expect(page.getByTestId('fact-cpu')).toContainText(/\d cores?$/)
    await expect(page.getByTestId('fact-swap')).toContainText(c.status === 'Running' ? /iB of .*iB/ : /^Swap[\d.]+ MiB$/)
    await expect(page.getByTestId('fact-root-disk')).toContainText(c.status === 'Running' ? /iB of .*iB/ : /[\d.]+ GiB/)
    // no wording of a VM anywhere on the page's tabs
    for (const t of TABS) {
      await page.goto(`/guests/${c.id}${t}`)
      await expect(page.getByTestId('ct-id')).toBeVisible()
      await expect(main(page).getByText('Loading…')).toHaveCount(0)
      expect(await main(page).innerText(), t || '/').not.toMatch(/\bVMs?\b|VMID|vCPU|guest agent|with RAM/)
    }
    await page.goto(`/guests/${c.id}/snapshots`)
    if (c.id < 314) await expect(page.getByTestId('snapshot-new')).not.toHaveAttribute('aria-disabled', 'true')
    else await refused(page, page.getByTestId('snapshot-new'), c.id === 314 ? 'A template cannot have snapshots' : NOT_MANAGED)
    if (c.id === 312) for (const s of ['before-upgrade', 'clean']) await expect(main(page)).toContainText(s)
    await page.goto(`/guests/${c.id}/backups`)
    await expect(main(page).locator('tbody tr')).toHaveCount(4)
    await expect(main(page)).toContainText(`${c.name} nightly`)
    await page.goto(`/guests/${c.id}/activity`)
    await expect(main(page)).toContainText(`Tasks and audit lines for CT ${c.id}`)
  })
}

test('Resources: the rows, and the pending changes of ci1 in the header, the tab and the table', async ({ page }) => {
  await page.goto('/guests/312')
  // phase 3: the header's chip opens the pending review, as a VM's does
  await page.getByTestId('header-pending').click()
  await expect(page).toHaveURL(/\/guests\/312\?panel=pending$/)
  await page.goto('/guests/312/resources')
  await expect(page.getByRole('navigation', { name: 'Container sections' })).toContainText('Resources3')
  await expect(page.getByTestId('ct-table').locator('thead th')).toHaveText(['Key', 'Type', 'Summary', 'Status', 'Actions'])
  await expect(page.getByTestId('ct-table').locator('tbody tr td:nth-child(2)')).toHaveText(['Memory', 'Swap', 'CPU', 'Root disk', 'Mount point', 'Network', 'DNS', 'Features', 'Console'])
  await expect(row(page, 'mp0')).toContainText('/var/lib/ci · scratch:vm-312-disk-1 · 40.0 GiB')
  await expect(row(page, 'features').getByTestId('pending-lines')).toHaveText('features: nesting=1 → nesting=0')
  await expect(row(page, 'dns').getByTestId('pending-lines')).toHaveText('nameserver: removed; searchdomain: acme.example → lab.acme.example')
  await expect(page.getByTestId('ct-table').locator('[data-status="pending"]')).toHaveCount(2)
  await page.goto('/guests/311/resources')
  await expect(row(page, 'rootfs')).toBeVisible()
  await expect(page.getByTestId('header-pending')).toHaveCount(0)
  await expect(page.getByTestId('pending-lines')).toHaveCount(0)
})

test('media1 is not managed: each reason in the API\'s words, on every tab; the others have no such list', async ({ page }) => {
  for (const t of TABS) {
    await page.goto(`/guests/315${t}`)
    await expect(page.getByTestId('ct-blocks').getByRole('listitem')).toHaveText([
      'The container is privileged. Proxmox can change that only with a restore of its backup as an unprivileged container.',
      "mp0 is the node's directory /srv/media. Change it in Proxmox: Resources."])
  }
  await page.goto('/guests/315/resources')
  await expect(row(page, 'mp0')).toContainText("Bind mount/media · the node's /srv/media · read-only · not backed up")
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-os')).toContainText('Debian')
  await expect(page.getByTestId('ct-blocks')).toHaveCount(0)
})

test('not managed: every action is disabled with its reason, and no link opens a dialog', async ({ page }) => {
  const writes = []
  page.on('request', (r) => { if (r.method() !== 'GET') writes.push(`${r.method()} ${r.url()}`) })
  await page.goto('/guests/315')
  await expect(page.getByRole('toolbar', { name: 'Container actions' })).toBeVisible()
  await expect(page.getByTestId('ct-blocks').getByRole('listitem')).toHaveCount(2)
  for (const a of ['Console', 'Shut down', 'Migrate']) await expect(header(page)).toContainText(`${a}: ${NOT_MANAGED}`)
  const enabled = () => page.locator('[role=menu] [role=menuitem]:not([aria-disabled=true]):not([disabled])').allInnerTexts()
  // the lists and the HA state are a look, not a change
  for (const [id, items, open] of [['power', ['Start', 'Shut down', 'Reboot', 'Stop'], []], ['snapshots', ['Take snapshot'], ['All snapshots (0)…']], ['backup', ['Back up now', 'Restore'], ['All backups…']], ['more', ['Clone', 'Delete container'], ['High availability…']]]) {
    await page.getByTestId(`menu-${id}`).click()
    const menu = page.locator('[role=menu]')
    for (const i of items) await expect(menu).toContainText(i)
    await expect(menu).not.toContainText(/Suspend|Resume|Reset|\bVM\b/)
    await expect(menu).toContainText(NOT_MANAGED)
    expect(await enabled(), id).toEqual(open)
    await page.keyboard.press('Escape')
  }
  expect(writes).toEqual([])
})

// ---- every way to an action ----

/** An item or button is disabled, says why (as text its description points at), and a click opens nothing. */
async function refused(page, item, reason = NOT_MANAGED) {
  await expect(item).toHaveAttribute('aria-disabled', 'true')
  expect(await described(item)).toContain(reason)
  await item.click({ force: true })
  await expect(page.locator('[data-testid$="-dialog"], [data-testid="snapshot-delete-form"], [data-testid="confirm-submit"]')).toHaveCount(0)
}
const NAMES = Object.fromEntries(CTS.map((c) => [c.id, c.name]))

test('row menus: every backup row of a container that is not managed is disabled with the reason; the others can be used', async ({ page }) => {
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshot-menu')).toHaveCount(2)
  for (const i of [0, 1]) {
    await page.getByTestId('snapshot-menu').nth(i).click()
    await expect(page.getByRole('menuitem')).toHaveText([/^Roll back…/, /^Delete…/])
    for (const id of ['snapshot-rollback', 'snapshot-delete']) await expect(page.getByTestId(id)).not.toHaveAttribute('aria-disabled', 'true')
    await page.keyboard.press('Escape')
  }
  for (const c of CTS) {
    await page.goto(`/guests/${c.id}/backups`)
    await expect(page.getByTestId('backup-menu')).toHaveCount(4)
    for (const i of [0, 1, 2, 3]) {
      await page.getByTestId('backup-menu').nth(i).click()
      await expect(page.getByRole('menuitem')).toHaveCount(1)
      if (c.id === 315) await refused(page, page.getByTestId('backup-restore'))
      else await expect(page.getByTestId('backup-restore')).not.toHaveAttribute('aria-disabled', 'true')
      await page.keyboard.press('Escape')
    }
  }
})

test('HA: a container that is not managed cannot be added; the others have the buttons and the HA page\'s row', async ({ page }) => {
  await page.goto('/guests/315?panel=ha')
  await refused(page, page.getByTestId('ha-add'))
  const open = (id) => expect(page.getByTestId(id)).not.toHaveAttribute('aria-disabled', 'true')
  await page.goto('/guests/311?panel=ha')
  for (const id of ['ha-change', 'ha-migrate', 'ha-remove']) await open(id)
  await page.goto('/guests/312?panel=ha')
  await open('ha-add')
  await page.goto('/ha')
  await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
  await expect(page.getByRole('menuitem')).toHaveCount(3)
  for (const id of ['ha-row-change', 'ha-row-move', 'ha-row-remove']) await open(id)
})

for (const id of [312, 314, 315]) {
  test(`links: no ?panel= of a thing that ${NAMES[id]} does not have, or may not change, opens a form`, async ({ page }) => {
    test.setTimeout(120_000)
    const writes = []
    page.on('request', (r) => { if (r.method() !== 'GET') writes.push(`${r.method()} ${r.url()}`) })
    const side = page.getByTestId('side-panel')
    const quiet = async (q) => {
      await expect(page.locator('dialog[open]:not([data-testid="side-panel"]), [data-testid="confirm-submit"], section[aria-label="Console"]'), q).toHaveCount(0)
    }
    expect(PANEL_IDS.length).toBeGreaterThan(30)
    for (const p of PANEL_IDS.filter((x) => id === 315 || !(CT_PANELS.includes(x) || (id === 312 ? CT_EDITORS.includes(x) : x === 'options')))) {
      await page.goto(`/guests/${id}?panel=${p}&row=net0&snap=clean`)
      await expect(side, p).toBeVisible()
      await expect(side, p).toContainText(`CT ${id} on node1`)
      if (p === 'snapshots') await expect(side.getByTestId('snapshot-new')).toHaveAttribute('aria-disabled', 'true')
      else if (p === 'ha') await expect(side.getByTestId('ha-add')).toHaveAttribute('aria-disabled', 'true')
      else if (p === 'restore') await expect(side.getByTestId('backup-row')).toHaveCount(4)
      else await expect(side.getByTestId('panel-unavailable'), p).toHaveText(`Unavailable: ${CT_PANELS.includes(p) || CT_EDITORS.includes(p) ? (id === 315 ? NOT_MANAGED : CT_TEMPLATE) : ctPanelReason(p, id === 314)}.`)
      // what can be used in it: a way out, and the menus of the snapshot rows (their items are tested above)
      expect(await side.locator('button:not([aria-disabled=true]):not([disabled]):not([data-testid="snapshot-menu"]):not([data-testid="backup-menu"]), input, select, textarea').evaluateAll((l) => l.map((e) => e.getAttribute('aria-label') ?? e.textContent).filter((x) => !/^Close/.test(x))), p).toEqual([])
      expect(await side.innerText(), p).not.toMatch(/\bVM\b/)
      await quiet(p)
    }
    for (const a of ACTIONS.filter((x) => id === 315 || ['suspend', 'resume', 'reset'].includes(x.id))) {
      await page.goto(`/guests/${id}?do=${a.id}&target=node2`)
      await expect(page).not.toHaveURL(/[?&]do=/)  // the page has read the link
      await expect(page.getByTestId('fact-os'), a.id).toContainText(/Debian|Alpine/)
      if (a.id === 'snapshot' || a.id === 'backup') await expect(side.getByTestId('panel-unavailable'), a.id).toHaveText(`Unavailable: ${NOT_MANAGED}.`)
      else await expect(side).toBeHidden()
      await quiet(a.id)
    }
    expect(writes).toEqual([])
  })
}

test('the header\'s chips are neutral: no colour of a state on any of them', async ({ page }) => {
  for (const c of CTS) {
    await page.goto(`/guests/${c.id}`)
    const chips = page.locator('[data-testid^="ct-chip-"]')
    await expect(chips).toHaveText(c.chips)
    for (const chip of await chips.all()) await expect(chip).toHaveClass(/(^| )bg-slate-100( |$)/)
  }
  await expect(page.getByTestId('ct-chip-not-managed')).toBeVisible()
})

test('no VM wording for a screen reader either: labels, titles, descriptions, menus', async ({ page }) => {
  const heard = () => page.evaluate(() => [...document.querySelectorAll('main, [role=menu]')].flatMap((r) => [r.textContent, ...[...r.querySelectorAll('*')].flatMap((e) => [e.getAttribute('aria-label'), e.getAttribute('title'),
    ...(e.getAttribute('aria-describedby') ?? '').split(' ').map((i) => document.getElementById(i)?.textContent)])]).filter((t) => /\bVMs?\b|VMID|vCPU|guest agent|online migration/.test(t ?? '')))
  for (const c of CTS) {
    for (const t of TABS) {
      await page.goto(`/guests/${c.id}${t}`)
      await expect(main(page).getByText('Loading…')).toHaveCount(0)
      expect(await heard(), `${c.id}${t}`).toEqual([])
      for (const m of await main(page).locator('button[aria-haspopup=menu]').all()) {
        await m.click()
        await expect(page.getByRole('menu')).toBeVisible()
        expect(await heard(), `${c.id}${t}, a menu`).toEqual([])
        await page.keyboard.press('Escape')
      }
    }
  }
})

test('moving: the button and the HA panel say that a running container restarts', async ({ page }) => {
  await page.goto('/guests/311')
  await page.getByTestId('action-migrate').hover()
  await expect(page.getByRole('tooltip')).toContainText('A running container restarts')
  await page.goto('/guests/311?panel=ha')
  await expect(page.getByTestId('ha-auto-rebalance')).toHaveText('May be moved by Proxmox CRS when it rebalances; a running container restarts')
  await page.getByTestId('ha-migrate').hover()
  await expect(page.getByRole('tooltip')).toContainText('a running container is shut down, moved and started again')
  await page.goto('/guests/214?panel=ha')
  await page.getByTestId('ha-migrate').hover()
  await expect(page.getByRole('tooltip')).toContainText('online migration if it runs')  // a VM moves live
})

test('Activity: each container\'s tasks, and their log in words', async ({ page }) => {
  for (const [id, type, title] of [[311, 'vzstart', 'Start · CT 311 · CT 311 on node4'], [312, 'vzsnapshot', 'Snapshot · CT 312 · CT 312 on node1'], [313, 'vzshutdown', 'Shut down · CT 313 · CT 313 on node1'],
    [314, 'vztemplate', 'Convert to template · CT 314 · CT 314 on node1'], [315, 'vzstart', 'Start · CT 315 · CT 315 on node1']]) {
    await page.goto(`/guests/${id}/activity`)
    const line = page.getByTestId('vm-activity-row').filter({ hasText: type }).first()
    await expect(line).toContainText('ok')
    await line.getByRole('button', { name: 'task log' }).click()
    await expect(page.getByRole('dialog').getByRole('heading')).toHaveText(title)
    await expect(page.getByTestId('task-log')).toContainText('TASK OK')
  }
})

test('an answer of the previous container, also a failed one, says nothing about the next', async ({ page }) => {
  await answer(page, '/vms/node1/312', 502, { error: 'upstream', detail: 'no node answered' })
  await answer(page, '/vms/node1/312/pending', 502, { error: 'upstream', detail: 'no node answered' })
  let go
  const held = new Promise((r) => { go = r })
  await page.route(/\/vms\/node4\/311(\/pending)?$/, async (r) => { await held; await r.continue() })
  await page.goto('/guests/312')
  await expect(page.getByTestId('ct-unreadable')).toBeVisible()
  await palette(page, 'assets1')
  await expect(page.getByTestId('ct-id')).toHaveText('CT 311')
  await expect(page.getByTestId('fact-os')).toContainText('Loading…')
  await expect(page.getByTestId('ct-unreadable')).toHaveCount(0)
  go()
  await page.locator('[data-tab=resources]').click()
  await expect(row(page, 'rootfs')).toBeVisible()
  await expect(page.getByTestId('pending-unreadable')).toHaveCount(0)
})

test('Resources: time zone, startup order, description, and an option without a name in the policy', async ({ page }) => {
  await page.route(/\/vms\/node1\/312$/, async (r) => {
    const body = await (await r.fetch()).json()
    Object.assign(body.data.config, { timezone: 'Europe/Berlin', startup: 'order=2,up=30', description: 'Build runner.\nAsk the platform team.\n', newoption: null })
    await r.fulfill({ json: body })
  })
  await page.goto('/guests/312/resources')
  await expect(row(page, 'timezone')).toContainText('Time zoneEurope/Berlin')
  await expect(row(page, 'startup')).toContainText('Startup orderorder=2,up=30')
  expect(await row(page, 'description').getByTestId('hw-summary').innerText()).toBe('Build runner.\nAsk the platform team.')
  await expect(row(page, 'newoption')).toHaveText('newoptionUnknown optionValue not shownNo actions')
  await page.goto('/guests/314')
  await expect(page.getByTestId('ct-chip-template')).toBeVisible()
  await expect(main(page)).not.toContainText('cloned from it')
})

test('Backups: a row of the other kind says so and is restored as what it is; an unread guest list is named', async ({ page }) => {
  const b = (kind, vmid) => ({ volid: `files:backup/vzdump-${kind}-${vmid}-2026_10_04-01_00_00.tar.zst`, format: 'tar.zst', size: 1e9, ctime: 1791075600, content: 'backup', vmid, subtype: kind, storage: 'files', storages: ['files'], volids: {}, encrypted: false, decrypts: [], pbs: false })
  for (const vmid of [312, 214]) {
    await answer(page, `/vms/node\\d/${vmid}/backups`, 200, { data: { backups: [b('qemu', vmid), b('lxc', vmid)], errors: [{ storage: 'guest list', error: 'no answer' }], locations: [], elsewhere: [], listed_with: 'ops', note: null }, fetched_at: 1, stale: false })
  }
  const via = page.getByTestId('backup-via')
  await page.goto('/guests/312/backups')
  await expect(via).toHaveText(['files tar.zst · of a VM', 'files tar.zst'])
  await expect(main(page)).toContainText('Could not read: guest list.')
  await page.goto('/guests/214/backups')
  await expect(via).toHaveText(['files tar.zst', 'files tar.zst · of a CT'])
  for (const [at, vmid, form] of [[1, 214, 'ct-restore-dialog'], [0, 214, 'restore-dialog'], [1, 312, 'ct-restore-dialog'], [0, 312, 'restore-dialog']]) {
    await page.goto(`/guests/${vmid}/backups`)
    await page.getByTestId('backup-menu').nth(at).click()
    await page.getByTestId('backup-restore').click()
    await expect(page.getByTestId(form)).toBeVisible()
    // over the guest only with a backup of its kind
    const over = page.getByTestId('restore-mode-overwrite')
    if ((vmid === 312) !== (at === 1)) await expect(over).toBeDisabled()
  }
})

// ---- the independent review's tests, with its assertions ----

test('review 1: another container\'s pending changes are never shown', async ({ page }) => {
  await page.goto('/guests/312/resources')
  await expect(page.getByTestId('header-pending')).toBeVisible()
  let go
  const held = new Promise((r) => { go = r })
  await page.route(/\/api\/.*\/vms\/node4\/311\/pending$/, async (r) => { await held; await r.continue() })
  await palette(page, 'assets1')
  await expect(page.getByTestId('ct-id')).toHaveText('CT 311')
  await expect(page.getByTestId('fact-os')).toContainText('Debian') // 311's own configuration is on screen
  const shown = await page.getByTestId('header-pending').allInnerTexts()
  await page.locator('[data-tab=resources]').click()
  await expect(page.getByTestId('ct-table')).toBeVisible()
  shown.push(...await page.getByTestId('pending-lines').allInnerTexts())
  go()
  expect(shown).toEqual([])
})

test('review 2: a container that can be read never says that it could not be read', async ({ page }) => {
  await page.addInitScript(() => {
    window.__alerts = []
    new MutationObserver((ms) => {
      for (const n of ms.flatMap((m) => [...m.addedNodes])) {
        const e = n.nodeType === 1 && (n.matches('[data-testid="ct-unreadable"]') ? n : n.querySelector('[data-testid="ct-unreadable"]'))
        if (e) window.__alerts.push(e.textContent)
      }
    }).observe(document, { childList: true, subtree: true })
  })
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-os')).toContainText('Debian')
  await palette(page, 'assets1')
  await expect(page.getByTestId('ct-id')).toHaveText('CT 311')
  await expect(page.getByTestId('fact-os')).toContainText('Debian')
  expect(await page.evaluate(() => window.__alerts)).toEqual([])
})

test('review 3: the HA panel of a container does not speak of an online migration', async ({ page }) => {
  await page.goto('/guests/311?panel=ha')
  await expect(page.getByTestId('ha-state')).toHaveText('started')
  expect(await page.getByTestId('side-panel').innerText()).not.toMatch(/online migration/)
})

test('review 4: a task log opened on a container\'s Activity tab names the container', async ({ page }) => {
  const upid = 'UPID:node1:00001000:0000A000:68E0A000:vzstart:312:root@pam:'
  await page.route(/\/api\/.*\/activity\?/, (r) => r.fulfill({ json: {
    data: [{ key: upid, source: 'cluster', time: 1759600000, user: 'root@pam', action: 'vzstart', task_type: 'vzstart', node: 'node1', vmid: 312, status: 'ok', detail: null, upid }],
    next_cursor: null, audit: true, errors: [], fetched_at: 1759600000, stale: false } }))
  await page.goto('/guests/312/activity')
  await page.getByRole('button', { name: 'task log' }).click()
  await expect(page.getByTestId('task-log')).toBeVisible()
  expect(await page.getByRole('dialog').innerText()).not.toMatch(/\bVM\b/)
})

test('review 5: the keyboard focus on a selected node card can be seen without its tooltip', async ({ page }) => {
  await page.goto('/guests')
  const card = page.getByTestId('node-card-node1')
  const button = page.getByRole('button', { name: 'Filter guests to node1' })
  await button.focus()
  await page.keyboard.press('Enter')
  await expect(button).toHaveAttribute('aria-pressed', 'true')
  await expect(page.getByRole('tooltip')).toHaveCount(1)
  await page.keyboard.press('Escape') // closes the tooltip, the focus stays
  await expect(page.getByRole('tooltip')).toHaveCount(0)
  await expect(button).toBeFocused()
  await page.waitForTimeout(300)
  // the card and 8 px around it, as pixels
  const c = await card.boundingBox()
  const shot = async () => (await page.screenshot({ clip: { x: c.x - 8, y: c.y - 8, width: c.width + 16, height: c.height + 16 } })).toString('base64')
  // the meters grow for a moment after the page is loaded: wait until two pictures are the same
  const still = async () => {
    let last = ''
    await expect.poll(async () => { const now = await shot(); const same = now === last; last = now; return same }, { intervals: [250] }).toBe(true)
    return last
  }
  const focused = await still()
  await button.evaluate((e) => e.blur())
  expect(await still() === focused, 'the focused card looks like the unfocused one').toBe(false)
})

test('review 7: menus of a container do not say VM to a screen reader', async ({ page }) => {
  await page.goto('/guests/312/backups')
  await page.getByTestId('backup-menu').first().click()
  const said = [await described(page.getByTestId('backup-restore').first())]
  await page.goto('/ha')
  await page.locator('[data-sid="ct:311"]').getByTestId('ha-row-menu').click()
  said.push(await described(page.getByTestId('ha-row-remove')))
  expect(said.filter((t) => /\bVM\b/.test(t))).toEqual([])
})

test('states: loading, configuration unreadable, pending unreadable', async ({ page }) => {
  let go
  const held = new Promise((r) => { go = r })
  await page.route(/\/vms\/node1\/312$/, async (r) => { await held; await r.fulfill({ status: 502, json: { error: 'upstream', detail: 'no node answered' } }) })
  await page.goto('/guests/312')
  await expect(page.getByTestId('fact-os')).toContainText('Loading…')
  await expect(page.locator('[data-testid^="ct-chip-"]')).toHaveCount(0)  // nothing is claimed before it is read
  go()
  await expect(page.getByTestId('ct-unreadable')).toContainText("The container's configuration could not be read")
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('ci1')
  await expect(page.getByTestId('fact-os')).toContainText('Could not be read')
  await expect(page.locator('[data-testid^="ct-chip-"]')).toHaveCount(0)
  await page.goto('/guests/312/resources')
  await expect(page.getByTestId('resources-unreadable')).toBeVisible()
  await page.goto('/guests/312/snapshots')
  await expect(page.getByTestId('snapshots-unreadable')).toHaveText('The snapshots could not be read.')
  await answer(page, '/vms/node4/311/pending', 502, { error: 'upstream', detail: 'no node answered' })
  await page.goto('/guests/311/resources')
  await expect(page.getByTestId('pending-unreadable')).toContainText('The pending changes could not be read')
  await expect(row(page, 'rootfs')).toBeVisible()
})

test('states: no backups, no ops token, no address', async ({ page }) => {
  const list = (over) => ({ data: { backups: [], errors: [], locations: [], elsewhere: [], listed_with: 'ops', note: null, ...over }, fetched_at: Date.now() / 1000, stale: false })
  await answer(page, '/vms/node4/311/backups', 200, list())
  await answer(page, '/vms/node1/312/backups', 200, list({ listed_with: 'read', note: 'Backups are listed with the ops token, which is not installed.' }))
  await answer(page, '/vms/node1/312/ips', 200, { data: { interfaces: [], reason: 'timeout' }, fetched_at: Date.now() / 1000, stale: false })
  await page.goto('/guests/311/backups')
  await expect(page.getByTestId('backups-empty')).toHaveText('No backups of this container on the backup storages node4 sees.')
  await page.goto('/guests/312/backups')
  await expect(main(page)).toContainText('Backups are listed with the ops token, which is not installed.')
  await expect(page.getByTestId('backups-empty')).toHaveCount(0)
  await page.goto('/guests/312')
  await expect(main(page)).toContainText('Proxmox did not answer in time')
})

for (const scheme of ['light', 'dark']) {
  for (const width of [1440, 390]) {
    test(`axe and width: ${scheme} ${width}px, every tab`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await setTheme(page, scheme)
      for (const url of [...TABS.map((t) => `/guests/312${t}`), '/guests/315', '/guests/315/resources', '/guests/313', '/guests/314', '/guests/314/resources']) {
        await page.goto(url)
        await expect(page.getByTestId('ct-id')).toBeVisible()
        await expect(main(page).getByText('Loading…')).toHaveCount(0)
        // once the configuration is read, Console turns to the main colour: not measured halfway
        await expect.poll(() => page.evaluate(() => document.getAnimations().filter((a) => a.playState === 'running' && a.effect.getTiming().iterations !== Infinity).length)).toBe(0)
        const r = await new AxeBuilder({ page }).include('main').withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()
        expect(r.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`), url).toEqual([])
        expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth), url).toBe(true)
      }
    })
  }
}

test('CT in the guest list, the node page, the palette; a container template is not offered for Deploy', async ({ page }) => {
  await page.goto('/guests')
  const guest = (id) => page.locator(`[data-testid=guest-table] tr[data-vmid="${id}"]`)
  await expect(page.getByTestId('chip-ct')).toHaveCount(4)
  await expect(guest(315).getByTestId('chip-ct')).toHaveText('CT')
  await expect(guest(315)).toContainText('10.20.0.85')
  await expect(guest(218).getByTestId('chip-ct')).toHaveCount(0)
  await expect(page.getByTestId('tile-templates')).toContainText('VM and CT templates')
  await page.goto('/nodes/node4')
  await expect(page.getByTestId('node-ha').locator('tr[data-vmid="311"]')).toContainText('CT')
  await page.goto('/nodes/node2')
  await expect(page.getByTestId('node-ha').getByRole('heading', { level: 2 })).toHaveText('Virtual machines')
  await page.goto('/ha')
  await expect(page.getByTestId('ha-resource-row').filter({ hasText: 'assets1' })).toContainText('ct:311')
  await page.keyboard.press('Control+k')
  const box = page.getByRole('combobox').last()
  const options = page.getByRole('option')
  await box.fill('ci1')
  await expect(options.filter({ hasText: 'CT 312' })).toHaveCount(1)
  await box.fill('debian-13-ct')
  await expect(options.filter({ hasText: 'CT template 314' })).toHaveCount(1)
  await box.fill('new debian-13-ct')
  await expect(options.filter({ hasText: /deploy/i }).filter({ hasText: 'debian-13-ct' })).toHaveCount(0)
})

test('a VM\'s page has what it had', async ({ page }) => {
  await page.goto('/guests/214')
  await expect(header(page)).toContainText('VMID 214')
  await expect(page.getByTestId('vm-ha')).toHaveText('HA: started')
  await expect(page.locator('[data-testid^="ct-"], [data-testid="fact-swap"], [data-testid="fact-root-disk"]')).toHaveCount(0)
  await expect(page.getByRole('navigation', { name: 'VM sections' }).getByRole('link')).toHaveText([/^Overview/, /^Hardware/, /^Snapshots/, /^Backups/, /^Firewall/, /^Activity/])
  await expect(main(page)).toContainText(/\d+ vCPU/)
  await expect(main(page)).toContainText(/guest agent, /)
  await page.getByTestId('menu-power').click()
  for (const i of ['Suspend', 'Reset']) await expect(page.locator('[role=menu]')).toContainText(i)
  await page.goto('/guests/214/hardware')
  await expect(page.getByTestId('hw-table').locator('thead th')).toHaveText(['Key', 'Type', 'Summary', 'Status', 'Actions'])
  await expect(page.getByTestId('hw-table').getByTestId('row-menu').first()).toBeVisible()
  await page.goto('/guests/214/resources')
  await expect(main(page)).toContainText('No tab "resources" on a VM page')
})

// ---- the final review; finding 2 is in prov.spec.js ----

test('finding 3: a console link to a container that is not managed asks for no console and does not call it a VM', async ({ page }) => {
  const writes = []
  page.on('request', (r) => { if (r.method() !== 'GET') writes.push(`${r.method()} ${new URL(r.url()).pathname}`) })
  await page.goto('/console/node1/315')
  await expect(page.locator('main')).toContainText('315')
  await page.waitForTimeout(1000)
  expect.soft(await page.locator('main').innerText()).not.toMatch(/\bVM\b/)
  await expect(page.getByTestId('console-unavailable')).toContainText(NOT_MANAGED)
  expect(writes).toEqual([])
})

test('finding 3: the console link names the container and connects by its own route only; the VM route refuses it', async ({ page }) => {
  const writes = []
  page.on('request', (r) => { if (r.method() !== 'GET') writes.push(new URL(r.url()).pathname.replace(/^.*(?=\/(cts|vms)\/)/, '')) })
  for (const c of CTS) {
    writes.length = 0
    await page.goto(`/console/${c.node}/${c.id}`)
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(`${c.name} CT ${c.id} on ${c.node}`)
    await expect(page).toHaveTitle(new RegExp(`^${c.name} · console`))
    if (c.id === 315) await expect(page.locator('section[aria-label="Console"], canvas')).toHaveCount(0)
    else if (c.status === 'Stopped') await expect(page.locator('main')).toContainText('The container is not running')
    else await expect(page.locator('canvas')).toBeVisible()
    expect(await page.locator('main').innerText()).not.toMatch(/\bVM\b/)
    expect(writes).toEqual(c.id < 313 ? [`/cts/${c.node}/${c.id}/console`] : [])
  }
  const r = await page.request.post('/api/v1/vms/node1/312/console', { headers: { 'X-Overvisor-Intent': '1' }, data: {} })
  expect([r.status(), (await r.json()).detail]).toEqual([400, 'This is a container: use its own actions'])
})

test('finding 3: from a VM\'s console window to a container\'s, nothing connects in between', async ({ page }) => {
  await page.goto('/console/node1/315')
  await expect(page.getByTestId('console-unavailable')).toBeVisible()
  await page.evaluate(() => { window.history.pushState(null, '', '/console/node4/214'); window.dispatchEvent(new PopStateEvent('popstate', { state: null })) })
  await expect(page.getByRole('heading', { level: 1 })).toContainText('VM 214 on node4')
  const writes = []
  page.on('request', (r) => { if (r.method() !== 'GET') writes.push(r.url()) })
  let go
  const held = new Promise((r) => { go = r })
  await page.route(/\/vms\/node1\/315$/, async (r) => { await held; await r.continue() })
  await page.evaluate(() => window.history.back())
  await expect(page).toHaveURL(/\/console\/node1\/315$/)
  await page.waitForTimeout(500)
  expect(writes).toEqual([])
  await expect(page.locator('main')).toContainText('Loading…')
  go()
  await expect(page.getByTestId('console-unavailable')).toBeVisible()
  expect(writes).toEqual([])
})

for (const [first, second, name] of [[312, 311, 'assets1'], [214, 218, 'shop1']]) {
  test(`finding 4: the Backups tab of ${first} never lists the backups of ${second}`, async ({ page }) => {
    const rows = page.getByTestId('backup-row')
    await page.goto(`/guests/${first}/backups`)
    await expect(rows.first()).toBeVisible()
    await palette(page, name)
    await expect(page).toHaveURL(new RegExp(`/guests/${second}$`))
    await page.locator('[data-tab=backups]').click()
    await expect(page.locator(`[data-testid=backup-row][data-volid*="/${second}/"]`).first()).toBeVisible()
    let go
    const held = new Promise((r) => { go = r })
    await page.route(new RegExp(`/vms/node\\d/${first}/backups$`), async (r) => { await held; await r.continue() })
    await page.evaluate(() => window.history.go(-2)) // the Back button's list: from one guest's tab to the other's
    await expect(page).toHaveURL(new RegExp(`/guests/${first}/backups$`))
    await page.waitForTimeout(300)
    const shown = await rows.evaluateAll((l) => l.map((e) => e.dataset.volid))
    go()
    expect(shown.filter((v) => v.includes(`/${second}/`))).toEqual([])
  })
}

test('finding 4: the Activity tab of 312 never lists the tasks of 311', async ({ page }) => {
  const rows = page.getByTestId('vm-activity-row')
  await page.goto('/guests/312/activity')
  await expect(rows).toHaveCount(2)
  await palette(page, 'assets1')
  await page.locator('[data-tab=activity]').click()
  await expect(rows).toHaveCount(1)
  let go
  const held = new Promise((r) => { go = r })
  await page.route(/\/activity\?.*vmid=312/, async (r) => { await held; await r.continue() })
  await page.evaluate(() => window.history.go(-2))
  await expect(page).toHaveURL(/\/guests\/312\/activity$/)
  await expect(page.getByTestId('vm-activity')).toContainText('CT 312')
  await page.waitForTimeout(300)
  await expect(rows).toHaveCount(0)
  await expect(page.getByTestId('vm-activity')).toContainText('Loading…')
  go()
  await expect(rows).toHaveCount(2)
})

test('finding 5: a panel that a container cannot have says so, and its title promises nothing', async ({ page }) => {
  const side = page.getByTestId('side-panel')
  for (const [panel, title, why] of [
    ['agent', 'QEMU agent', 'A container has no QEMU agent'], ['cloudinit', 'Cloud-Init', 'A container has no Cloud-Init drive'],
    ['add-serial', 'Add serial port', 'A container has no serial port'], ['convert-vm', 'Template', 'A container template cannot be turned back'], ['memory', 'Memory and swap', CT_TEMPLATE]]) {
    await page.goto(`/guests/314?panel=${panel}`)
    await expect(side.getByRole('heading').first()).toHaveText(`${title} · debian-13-ct`)
    await expect(side.getByTestId('panel-unavailable')).toHaveText(`Unavailable: ${why}.`)
  }
})

for (const scheme of ['light', 'dark']) {
  for (const width of [1440, 1280, 700, 390]) {
    test(`finding 7: the template's page, ${scheme} ${width}px: nothing sticks out of its card or its column`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 })
      await setTheme(page, scheme)
      await page.goto('/guests/314')
      const overview = page.getByTestId('vm-overview')
      await expect(overview.getByText('Unknown', { exact: true })).toHaveCount(2) // CPU and memory health
      await expect(overview.getByText('No data yet', { exact: true })).toHaveCount(5) // four charts and the line of pressure
      await page.getByTestId('pressure-toggle').click()
      const out = await overview.evaluate((el) => {
        const box = (e) => e.getBoundingClientRect()
        const text = (e) => { const r = document.createRange(); r.selectNodeContents(e); return r.getBoundingClientRect() }
        const charts = [...el.querySelectorAll('section[aria-label$=" chart"]')].filter((c) => box(c.querySelector('.border-dashed')).bottom > box(c).bottom).map((c) => c.getAttribute('aria-label'))
        const health = ['fact-cpu-health', 'fact-mem-health'].filter((id) => { const f = el.querySelector(`[data-testid=${id}]`); return text(f.querySelector(`[data-testid=${id}-state]`)).right > box(f).right + 0.5 })
        return { charts, health, seen: el.querySelectorAll('section[aria-label$=" chart"]').length }
      })
      expect(out).toEqual({ charts: [], health: [], seen: 5 })
    })
  }
}

test('finding 7: on a narrow screen the Summary column of Resources has the most room, and nothing is cut off', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  for (const id of [311, 312, 315]) {
    await page.goto(`/guests/${id}/resources`)
    await expect(row(page, 'cores')).toContainText('cores, cpulimit, cpuunits')
    const w = await row(page, 'cores').evaluate((tr) => {
      const table = tr.closest('[data-scroll-region]')
      return { cells: [...tr.children].filter((c) => c.offsetWidth).map((c) => c.offsetWidth), room: table.clientWidth, wide: table.scrollWidth }
    })
    expect(w.cells).toHaveLength(id === 315 ? 3 : 4) // the type stands above the key; phase 3: one more for the row's menu, where it can be changed
    expect(w.cells[1], `${id}: ${JSON.stringify(w)}`).toBeGreaterThan(1.5 * Math.max(w.cells[0], ...w.cells.slice(2))) // before: about 60 px
    expect(w.cells[0]).toBeLessThan(w.room / 3)
    expect(w.wide).toBeLessThanOrEqual(w.room)
    await expect(row(page, 'cores')).toHaveText(/CPU/)
  }
})

test.describe('prototype build', () => {
  test.use({ baseURL: `http://127.0.0.1:${Number(process.env.PW_PORT) || 4173}` })
  test('the same facts from the example data: chips, address, pending changes, reasons', async ({ page }) => {
    await page.goto('/guests/312/resources')
    await expect(row(page, 'dns').getByTestId('pending-lines')).toContainText('lab.acme.example')
    await page.goto('/guests/315')
    await expect(page.getByTestId('ct-blocks').getByRole('listitem')).toHaveCount(2)
    await expect(page.getByTestId('ip-source')).toHaveText('read by Proxmox')
    await page.goto('/guests')
    await expect(page.locator('tr[data-vmid="315"]')).toContainText('10.20.0.85')
    await expect(page.locator('tr[data-vmid="218"]').getByTestId('ip-none')).toContainText('No guest-agent data')
  })

  test('a node card filters wherever it is clicked, once', async ({ page }) => {
    await page.goto('/guests')
    const card = page.getByTestId('node-card-node1')
    for (const at of [card, card.getByTestId('node-state-mem-node1'), card.getByTestId('node-marker-gpu')]) {
      await at.click()
      await expect(page).toHaveURL(/[?&]node=node1(&|$)/)
      await at.click()
      await expect(page).not.toHaveURL(/node=/)
      await expect(card).not.toHaveAttribute('data-active', /.*/)
    }
    // the focus: a ring of the whole card's, thicker than the card's own edge
    const ring = () => card.evaluate((e) => getComputedStyle(e).boxShadow)
    const button = page.getByRole('button', { name: 'Filter guests to node1' })
    await button.evaluate((e) => e.blur())
    const plain = await ring()
    await page.keyboard.press('Tab') // from here on the focus counts as the keyboard's
    await button.focus()
    await expect.poll(ring).toMatch(/ 0px 0px 0px 2px/)
    expect(plain).not.toMatch(/ 0px 0px 0px 2px/)
    await page.keyboard.press('Enter')
    await expect(page).toHaveURL(/[?&]node=node1(&|$)/)
  })
})
