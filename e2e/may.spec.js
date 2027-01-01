// SPDX-License-Identifier: AGPL-3.0-or-later
// Buttons by the person's own Proxmox rights (src/lib/may.js): disabled with the reason where a privilege is missing, and as before wherever that is not known.
// The pve build against the mock API (e2e/mock-personpve.mjs, ?may=). Also the small corrections beside it: names for groups, "No data yet", a new backup, and
// the node in the storage page's address. SHOTS=<directory> also writes the pictures there.
import AxeBuilder from '@axe-core/playwright'
import { expect, headerAction, menuItem, rowMenuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })

const SIGNED_IN = 'case=signed_in_some&changes=1'
const lacks = (what, on) => `Your Proxmox account lacks ${what} on ${on}`
const hook = (page, query) => page.request.get(`/__mock/personpve?${query}`)
async function start(page, query) {
  await page.goto('/__mock/session?role=admin&task_ms=600')
  await hook(page, query)
}
/** Opens a page and waits until what the account may do there has been answered. */
async function open(page, path, on) {
  const answers = [].concat(on).map((o) => page.waitForResponse((r) => r.url().endsWith(`/pve-signin/may?on=${o}`)))
  await page.goto(`/c/acme-lab${path}`)
  await Promise.all(answers)
}
const asked = async (page) => (await (await page.request.get('/__mock/calls')).json()).filter((c) => c.path.includes('/pve-signin/may'))
const off = async (at, why) => {
  await expect(at).toHaveAttribute('aria-disabled', 'true')
  await expect(at).toHaveAttribute('title', why)
  await expect(at).toHaveAccessibleDescription(new RegExp(why.replace(/[.()/]/g, '\\$&')))
}
const on = async (at) => {
  await expect(at).toBeVisible()
  await expect(at).not.toHaveAttribute('aria-disabled', 'true')
}
const close = async (page) => { await page.keyboard.press('Escape'); await expect(page.getByRole('menu')).toHaveCount(0) }
const shot = async (page, name) => { if (process.env.SHOTS) await page.screenshot({ path: `${process.env.SHOTS}/${name}.png` }) }
const axe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}

test('few rights, a VM: each menu says what is missing, the rest works', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  await off(await headerAction(page, 'migrate'), lacks('VM.Migrate', '/vms/214'))
  await on(await headerAction(page, 'console'))
  await off(await menuItem(page, 'power', 'power-reboot'), lacks('VM.PowerMgmt', '/vms/214'))
  // what its state forbids is said first
  await expect((await menuItem(page, 'power', 'power-start')).getByTestId('menu-item-reason')).toHaveText('Already running')
  await shot(page, 'guest-power-light')
  await close(page)
  for (const [menu, item, what] of [['edit', 'edit-memory', 'VM.Config.Memory'], ['edit', 'edit-cpu', null], ['edit', 'edit-boot', null], ['add', 'add-disk', 'VM.Config.Disk'],
    ['snapshots', 'snap-take', null], ['backup', 'backup-now', null], ['backup', 'backup-restore-open', null]]) {
    const it = await menuItem(page, menu, item)
    await (what ? off(it, lacks(what, '/vms/214')) : on(it))
    await close(page)
  }
  await page.goto('/c/acme-lab/guests/214/hardware')
  await off(await rowMenuItem(page, page.getByTestId('hw-row-memory'), 'row-menu', 'row-edit'), lacks('VM.Config.Memory', '/vms/214'))
  await close(page)
  await on(await rowMenuItem(page, page.getByTestId('hw-row-processor'), 'row-menu', 'row-edit'))
  await close(page)
  await page.goto('/c/acme-lab/guests/214/firewall')
  await expect(page.getByTestId('vm-firewall')).toContainText(lacks('VM.Config.Network', '/vms/214'))
})

test('few rights, a template: back to a VM, and Delete', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/901', 'vms/901')
  await off(page.getByTestId('template-convert-vm'), lacks('VM.Allocate', '/vms/901'))
  await off(await menuItem(page, 'more', 'vm-delete'), lacks('VM.Allocate', '/vms/901'))
  await off(page.getByTestId('vm-convert-vm'), lacks('VM.Allocate', '/vms/901'))
})

test('few rights: a click and the Enter key do nothing, and nothing is sent', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  const reboot = await menuItem(page, 'power', 'power-reboot')
  await off(reboot, lacks('VM.PowerMgmt', '/vms/214'))
  await reboot.click({ force: true })
  await reboot.press('Enter')
  await expect(page.getByTestId('inline-confirm-submit')).toHaveCount(0)
  expect(await (await page.request.get('/__mock/writes')).json()).toEqual([])
})

test('the keyboard reaches the reason', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  await page.getByTestId('power-main').focus()
  await page.keyboard.press('Tab')
  await expect(page.getByTestId('menu-power')).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page.getByTestId('power-start')).toBeFocused()
  await page.keyboard.press('ArrowDown')
  await expect(page.getByTestId('power-shutdown')).toBeFocused()
  await off(page.getByTestId('power-shutdown'), lacks('VM.PowerMgmt', '/vms/214'))
  await expect(page.getByTestId('power-shutdown').getByTestId('menu-item-reason')).toBeVisible()
})

test('few rights, HA of a guest: its buttons ask for the right on the cluster', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  await (await menuItem(page, 'edit', 'edit-ha')).click()
  await off(page.getByTestId('vm-ha-section').getByTestId('ha-change'), lacks('Sys.Console', '/'))
})

test('few rights, a container', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await page.goto('/c/acme-lab/guests')
  const ct = await page.evaluate(async () => (await (await fetch('/api/v1/clusters/acme-lab/cluster/resources')).json()).data.find((g) => g.type === 'lxc' && g.status === 'running' && !g.template).vmid)
  await open(page, `/guests/${ct}`, `vms/${ct}`)
  await off(await menuItem(page, 'power', 'power-shutdown'), lacks('VM.PowerMgmt', `/vms/${ct}`))
  await close(page)
  await off(await menuItem(page, 'edit', 'edit-nesting'), lacks('VM.Allocate', `/vms/${ct}`))
  await on(page.getByTestId('edit-cpu'))
  await shot(page, 'container-edit-light')
})

test('few rights, files on a storage', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await page.goto('/c/acme-lab/storage')
  const storage = await page.getByTestId('content-storage').inputValue()
  const add = lacks('Datastore.AllocateTemplate', `/storage/${storage}`), del = lacks('Datastore.Allocate', `/storage/${storage}`)
  await off(page.getByTestId('content-upload'), add)
  await off(page.getByTestId('content-download'), add)
  await off(page.getByTestId('content-delete').first(), del)
  await expect(page.getByTestId('content-add-why')).toHaveText(`Upload, From URL: ${add}`)
  await expect(page.getByTestId('content-delete-why')).toHaveText(`Delete: ${del}`)
  await page.getByTestId('content-upload').click({ force: true })
  await expect(page.getByTestId('upload-dialog')).toHaveCount(0)
  await page.getByTestId('storage-content').scrollIntoViewIfNeeded()
  await shot(page, 'storage-files-light')
})

test('few rights, a node: its power is there, maintenance is not', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/nodes/node1', ['nodes/node1', 'cluster'])
  await off(await menuItem(page, 'node', 'maintenance-toggle'), lacks('Sys.Modify', '/'))
  await on(page.getByTestId('node-reboot'))
  await on(page.getByTestId('node-shutdown'))
  await shot(page, 'node-light')
  await hook(page, `${SIGNED_IN}&may=none`)
  await open(page, '/nodes/node1', ['nodes/node1', 'cluster'])
  await off(await menuItem(page, 'node', 'node-reboot'), lacks('Sys.PowerMgmt', '/nodes/node1'))
})

/** Nothing on the page is disabled for a right. */
async function asBefore(page) {
  await on(page.getByTestId('power-main'))
  await on(await menuItem(page, 'power', 'power-reboot'))
  await close(page)
  await on(await menuItem(page, 'edit', 'edit-memory'))
  await close(page)
  await expect(page.locator('body')).not.toContainText('Your Proxmox account lacks')
}
test('all rights: as before', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=all`)
  await open(page, '/guests/214', 'vms/214')
  await asBefore(page)
})
for (const [name, query] of [['not signed in', 'case=not_signed_in&changes=1&may=few'], ['a cluster without the setting', 'case=off&may=few'], ['changes with the shared account', 'case=signed_in_some&may=few']]) {
  test(`${name}: as before, and nothing is asked`, async ({ page }) => {
    await start(page, query)
    await page.goto('/c/acme-lab/guests/214')
    await asBefore(page)
    expect(await asked(page)).toEqual([])
  })
}
for (const may of ['failed', 'slow']) {
  test(`no answer (${may}): as before`, async ({ page }) => {
    await start(page, `${SIGNED_IN}&may=${may}`)
    const sent = page.waitForRequest(/\/pve-signin\/may\?on=vms\/214$/)
    await page.goto('/c/acme-lab/guests/214')
    await sent
    await asBefore(page)
  })
}

test('an answer is good for a minute, and a failed one takes it away', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await page.clock.install()
  await open(page, '/guests/214', 'vms/214')
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  await hook(page, `${SIGNED_IN}&may=slow`)
  await page.clock.runFor(45_000)
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  await page.clock.runFor(16_000)
  await on(page.getByTestId('power-main'))
})

test('signed out in between: what was known goes at once', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  const other = await page.context().newPage()
  await other.goto('/c/acme-lab')
  await other.getByTestId('pve-account-act').click()
  await expect(other.getByTestId('pve-account')).toContainText('Not signed in')
  await other.close()
  await expect(page.getByTestId('pve-signin-bar')).toBeVisible()
  await asBefore(page)
})

test('from one guest to the next: the answer is not taken along', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214', 'vms/214')
  await off(page.getByTestId('power-main'), lacks('VM.PowerMgmt', '/vms/214'))
  await hook(page, `${SIGNED_IN}&may=slow`)
  await page.evaluate(() => { window.history.pushState({}, '', '/c/acme-lab/guests/218'); window.dispatchEvent(new PopStateEvent('popstate')) })
  await expect(page.getByTestId('vm-header')).toContainText('218')
  await expect(page.locator('body')).not.toContainText('Your Proxmox account lacks')
})

test('a form that is open keeps what was typed when the answer comes', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&may=none')
  await page.goto('/c/acme-lab/guests/214?panel=snapshot')
  await page.getByTestId('snapshot-name').fill('before-upgrade')
  await hook(page, `${SIGNED_IN}&may=none`)
  const answer = page.waitForResponse(/\/pve-signin\/may\?on=vms\/214$/)
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
  await answer
  await expect(page.locator('[data-testid=power-main]')).toHaveAttribute('aria-disabled', 'true')
  await expect(page.getByTestId('snapshot-name')).toHaveValue('before-upgrade')
})

for (const theme of ['light', 'dark']) {
  for (const [size, viewport] of [['wide', { width: 1440, height: 1000 }], ['phone', { width: 390, height: 844 }]]) {
    test(`axe and no sideways scrolling: ${theme}, ${size}`, async ({ page }) => {
      await page.setViewportSize(viewport)
      await setTheme(page, theme)
      await start(page, `${SIGNED_IN}&may=none`)
      for (const [name, path, asks, menu] of [['guest', '/guests/214', 'vms/214', size === 'phone' ? 'more' : 'power'], ['storage', '/storage', null, null], ['node', '/nodes/node1', ['nodes/node1', 'cluster'], 'node']]) {
        if (asks) await open(page, path, asks)
        else {
          await page.goto(`/c/acme-lab${path}`)
          await expect(page.getByTestId('content-add-why')).toBeVisible()
          await page.getByTestId('storage-content').scrollIntoViewIfNeeded()
        }
        if (name === 'guest') await off(page.getByTestId(size === 'phone' ? 'action-console' : 'power-main'), lacks(size === 'phone' ? 'VM.Console' : 'VM.PowerMgmt', '/vms/214'))
        if (menu) {
          await page.getByTestId(`menu-${menu}`).click()
          await expect(page.getByTestId('menu-item-reason').filter({ hasText: 'Your Proxmox account lacks' }).first()).toBeVisible()
        }
        expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0)
        await axe(page)
        await shot(page, `${name}-none-${theme}-${size}`)
      }
    })
  }
}

test('Access: a group has its name where site.json gives one, with the id as title', async ({ page }) => {
  await page.goto('/__mock/session?role=admin')
  await page.goto('/__mock/clusters?set=three')
  await page.request.get('/__mock/access?roles=acme-lab:admin,lab2:admin,edge:admin&global=1&names=1')
  await page.goto('/clusters')
  const t = page.getByTestId('access')
  await expect(t.locator('tr[data-cluster=lab2] li')).toHaveText(['lab2-viewers', 'Lab night shift', 'Lab admins'])
  await expect(t.getByText('Lab night shift')).toHaveAttribute('title', '00000000-0000-0000-0000-0000000000b7')
  await expect(t.getByText('edge-admins')).not.toHaveAttribute('title')
  await shot(page, 'access-names')
})

test('a guest without chart data yet says so; a failed read does not', async ({ page }) => {
  await start(page, 'case=off')
  const rrd = (fulfill) => page.route(/\/vms\/node\d\/214\/rrd/, (r) => r.fulfill(fulfill))
  await rrd({ json: { data: [], fetched_at: 1798797600, stale: false } })
  await page.goto('/c/acme-lab/guests/214')
  await expect(page.getByText('No data yet').first()).toBeVisible()
  await expect(page.getByRole('region', { name: 'CPU chart' })).toContainText('No data yet')
  expect(await page.getByRole('region', { name: 'CPU chart' }).evaluate((c) => c.querySelector('.border-dashed').getBoundingClientRect().bottom <= c.getBoundingClientRect().bottom)).toBe(true)
  await shot(page, 'no-data-yet')
  await page.unroute(/\/vms\/node\d\/214\/rrd/)
  await rrd({ status: 502, json: { error: 'pve_error', upstream_status: 595 } })
  await page.reload()
  await expect(page.getByRole('region', { name: 'CPU chart' })).toContainText('Unknown')
  await expect(page.getByText('No data yet')).toHaveCount(0)
})

test('the lists of backups are read again when a backup has ended', async ({ page }) => {
  await start(page, 'case=off')
  await page.goto('/c/acme-lab/guests/214/backups')
  await expect(page.getByTestId('vm-backups')).toBeVisible()
  const order = []
  page.on('response', async (r) => {
    if (/\/tasks\/node\d\/UPID[^/]*vzdump[^/]*$/.test(decodeURIComponent(r.url()))) order.push(`task ${(await r.json()).status ?? (await r.json()).data?.status}`)
    if (/\/vms\/node\d\/214\/backups$/.test(r.url())) order.push('list')
  })
  await page.getByTestId('backup-new').click()
  await page.getByTestId('inline-confirm-submit').click()
  await expect.poll(() => order.slice(order.indexOf('task stopped')), { timeout: 15_000 }).toEqual(expect.arrayContaining(['task stopped', 'list']))
})

test('Storage: the node in the address is the one whose contents are shown', async ({ page }) => {
  await start(page, 'case=off')
  for (const query of ['?node=node3', '?name=local&node=node3']) {
    const read = page.waitForRequest((r) => /\/storage\/[^/]+\/content\?/.test(r.url()))
    await page.goto(`/c/acme-lab/storage${query}`)
    expect((await read).url()).toContain('/nodes/node3/')
    await expect(page.getByTestId('content-node')).toHaveValue('node3')
  }
  await expect(page.getByTestId('content-storage')).toHaveValue('local')
  await page.getByTestId('content-node').selectOption('node2') // a choice by hand stays
  await expect(page.getByTestId('content-node')).toHaveValue('node2')
})

test('Storage: a node in the address that is gone does not lose the storage beside it', async ({ page }) => {
  await start(page, 'case=off')
  await page.goto('/c/acme-lab/storage')
  const pick = page.getByTestId('content-storage')
  await expect(pick).toBeVisible()
  const other = (await pick.locator('option').evaluateAll((o) => o.map((x) => x.value))).at(-1)
  await page.goto(`/c/acme-lab/storage?name=${other}`)
  await expect(pick).toHaveValue(other)
  await page.goto(`/c/acme-lab/storage?name=${other}&node=gone1`)
  await expect(pick).toHaveValue(other, { timeout: 3000 })
})

test('few rights, the firewall of a guest: its buttons and menus have the reason as their title too', async ({ page }) => {
  await start(page, `${SIGNED_IN}&may=few`)
  await open(page, '/guests/214/firewall', 'vms/214')
  const why = lacks('VM.Config.Network', '/vms/214'), tab = page.getByTestId('vm-firewall')
  await expect(tab).toContainText(why)
  await off(tab.locator('button[aria-disabled=true]').first(), why)
  await open(page, '/guests/251/firewall', 'vms/251') // one with rows
  await off(tab.getByTestId('fw-menu').first(), lacks('VM.Config.Network', '/vms/251'))
})
