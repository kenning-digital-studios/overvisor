// SPDX-License-Identifier: AGPL-3.0-or-later
// Backups that each person reads with their own Proxmox account, and the checks before a move: the pve build against the mock API (e2e/mock-personpve.mjs,
// ?backups=…&then=…, the API's own example answers). PVE_SHOTS=<directory> also writes the pictures there.
import AxeBuilder from '@axe-core/playwright'
import { test as base } from '@playwright/test'
import { NOT_CONNECTED } from '../src/data/demoCopies.js'
import { expect, setTheme } from './helpers'

const PORT = (Number(process.env.PW_PORT) || 4173) + 1
const LIVE = `http://127.0.0.1:${PORT}`
const PROVIDER = `https://127.0.0.1:${PORT}/__mock/provider`
const SHOTS = process.env.PVE_SHOTS
const PHONE = { width: 390, height: 844 }
const SIGN_IN = 'tank-backup: sign in to Proxmox to see its backups'
const PART = 'tank-backup: not all shown. Your Proxmox account may not see every backup on it'

// As in personpve-changes.spec.js: the sign-in is in a window of its own.
const test = base.extend({
  context: async ({ context }, use) => {
    const foreign = []
    context.on('request', (req) => { const u = req.url(); if (!u.startsWith(`${LIVE}/`) && !u.startsWith(`${PROVIDER}?`) && !/^(?:data|blob):/.test(u)) foreign.push(u) })
    await context.route(`${PROVIDER}?*`, async (route) => route.fulfill({ response: await route.fetch({ url: route.request().url().replace('https:', 'http:') }) }))
    await context.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill({ json: { data: NOT_CONNECTED, fetched_at: 1798661400, stale: false } }))
    await use(context)
    expect(foreign, 'requests to other hosts').toEqual([])
  },
})
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce', serviceWorkers: 'block', timezoneId: 'UTC' })

const line = (page) => page.getByTestId('backups-unread')
const act = (at) => at.getByTestId('pve-signin')
const question = (page) => page.getByRole('dialog', { name: 'Sign in to Proxmox' })
const guest = (page, vmid) => page.locator(`[data-testid=backups-guest][data-vmid="${vmid}"]`)
const tones = (at) => at.locator('[data-tone]').evaluateAll((els) => els.map((e) => e.dataset.tone))
const shot = async (page, name) => { if (SHOTS) await page.screenshot({ path: `${SHOTS}/${name}.png` }) }
const sideways = (page) => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
const axe = async (page) => {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().filter((a) => a instanceof CSSTransition).map((a) => a.finished)))
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
}
async function start(page, query = 'case=not_signed_in&changes=1&backups=not_read', role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.request.get(`/__mock/personpve?${query}`)
}
const SIGNED_IN = 'case=signed_in_all&changes=1&backups=not_read'
const COLOURED = /(?:emerald|amber|rose)-/

const PLACES = {
  'the Backups page': ['/backups', 'backups-page'],
  'the restore list': ['/storage', 'storage-content'],
  'a guest\'s Backups tab': ['/guests/210/backups', 'vm-backups'],
}
async function open(page, place) {
  const [path, testid] = PLACES[place]
  await page.goto(`/c/acme-lab${path}`)
  if (path === '/storage') {
    const backups = page.getByTestId('content-kind-backup')
    const storage = page.getByTestId('content-storage')
    for (const name of await storage.locator('option').evaluateAll((o) => o.map((x) => x.value))) {
      if (await backups.count()) break
      await storage.selectOption(name)
    }
    await backups.click()
  }
  const at = page.getByTestId(testid)
  await expect(at).toBeVisible()
  return at
}

for (const place of Object.keys(PLACES)) {
  test(`${place}: not read, one line with the button, and read again by itself after the sign-in`, async ({ page }) => {
    await start(page)
    const at = await open(page, place)
    await expect(line(at)).toHaveCount(1)
    await expect(line(at).getByRole('listitem')).toHaveText([SIGN_IN])
    expect(await line(at).getAttribute('class')).not.toMatch(COLOURED)
    await act(line(at)).click()
    await expect(line(at)).toHaveCount(0)
    await expect(at).toContainText(place === 'the Backups page' ? 'never backed up' : /2026-12-30|vzdump-qemu-210/)
  })

  test(`${place}: read in part, the line without a button`, async ({ page }) => {
    await start(page, `${SIGNED_IN}&then=part`)
    const at = await open(page, place)
    await expect(line(at).getByRole('listitem')).toHaveText([PART])
    await expect(act(line(at))).toHaveCount(0)
  })

  test(`${place}: all read, and a cluster without the setting: no line`, async ({ page }) => {
    await start(page, SIGNED_IN)
    const at = await open(page, place)
    await expect(at).toContainText(place === 'the Backups page' ? 'web-1' : /2026-12-30|vzdump-qemu-210/)
    await expect(line(page)).toHaveCount(0)
    await start(page, 'case=off')
    await open(page, place)
    await page.waitForLoadState('networkidle')
    await expect(line(page)).toHaveCount(0)
  })
}

test('a guest that is not known is neutral, and counted neither as backed up nor as late', async ({ page }) => {
  await start(page)
  await open(page, 'the Backups page')
  await expect(page.getByTestId('sum-fresh')).toHaveText('1of 3 backed up')
  await expect(page.getByTestId('sum-unknown')).toHaveText('2not known')
  await expect(page.getByTestId('sum-late')).toHaveCount(0)
  await expect(page.getByTestId('sum-never')).toHaveCount(0)
  for (const vmid of [210, 301]) {
    await expect(guest(page, vmid)).toHaveAttribute('data-state', 'unknown')
    await expect(guest(page, vmid).getByTestId('unknown-why')).toHaveText('tank-backup was not read (sign in to Proxmox)')
    expect(await guest(page, vmid).innerHTML()).not.toMatch(COLOURED)
  }
  await expect(guest(page, 205)).toHaveAttribute('data-state', 'fresh')
  await page.getByTestId('problems-only').click()
  await expect(page.getByTestId('backups-guest')).toHaveCount(2)
  await page.goto('/c/acme-lab/backups?show=late')
  await expect(page.getByTestId('guests-none')).toContainText('Unknown: what is on tank-backup')
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('deleted-unknown').or(page.getByTestId('deleted-none'))).not.toContainText('every backup belongs')
})

test('an old backup that was found elsewhere: its age, no "late", and no green chip', async ({ page }) => {
  await start(page)
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), async (r) => {
    const json = await (await r.fetch()).json()
    json.data.guests[1].last = { ...json.data.guests[0].last, ctime: json.fetched_at - 9 * 86400 }
    json.data.guests[1].count = 1
    await r.fulfill({ json })
  })
  await open(page, 'the Backups page')
  await expect(guest(page, 210)).toContainText('9 d')
  await expect(guest(page, 210).getByTestId('unknown-why')).toHaveText('Newer ones not known: tank-backup was not read (sign in to Proxmox)')
  await expect(guest(page, 210)).not.toContainText('late')
  expect(new Set(await tones(guest(page, 210)))).toEqual(new Set(['none']))
  expect(await tones(guest(page, 205))).toContain('good')
  await expect(page.getByTestId('sum-verified')).toHaveText('1of 1 verified')
})

test('nothing at all was read: said, with no figures', async ({ page }) => {
  await start(page, 'case=not_signed_in&changes=1&backups=nothing_read')
  await open(page, 'the Backups page')
  await expect(page.getByTestId('backups-unknown')).toHaveText('The backups are unknown: No backup storage was read: sign in to Proxmox.')
  await expect(page.getByTestId('cell-backups')).toHaveCount(0)
  await expect(guest(page, 205)).not.toContainText('No backup in')
  await expect(act(line(page))).toBeVisible()
})

test('a viewer can sign in to see them too', async ({ page }) => {
  await start(page, undefined, 'viewer')
  const at = await open(page, 'the Backups page')
  await act(line(at)).click()
  await expect(line(at)).toHaveCount(0)
})

test('the cluster page\'s tile: not known is not "None late"', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab')
  const tile = page.getByTestId('agg-backups')
  await expect(tile).toContainText('2 not known')
  await expect(tile).toContainText('not read: tank-backup')
  await expect(tile).not.toContainText('None late')
  await act(page.getByTestId('pve-signin-bar')).click()
  await expect(tile).toContainText('1 not backed up')
})

for (const [kind, vmid] of [['a VM', 218], ['a container', 311]]) {
  test(`the check before the migration of ${kind} asks for the sign-in, and runs by itself after it`, async ({ page }) => {
    await start(page)
    await page.goto(`/c/acme-lab/guests/${vmid}?do=migrate`)
    const dialog = page.getByRole('dialog', { name: /^Migrate / })
    const target = dialog.locator('input[name=target]:not([disabled])').first()
    await target.check({ force: true }) // the radio itself is under its card
    await expect(question(page)).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(question(page)).toHaveCount(0)
    const check = dialog.getByTestId('migrate-check')
    await expect(check).toContainText('The check could not run: Sign in to Proxmox on acme-lab first')
    expect(await check.getAttribute('class')).not.toMatch(COLOURED)
    await expect(dialog.getByTestId('migrate-submit')).toHaveAttribute('aria-disabled', 'true')
    await axe(page)
    await shot(page, `migrate-${vmid}`)
    await act(check).click()
    await expect(check).toHaveAttribute('data-state', 'done')
    await expect(target).toBeChecked()
    await expect(question(page)).toHaveCount(0)
  })
}

test('the plan of a move to another cluster asks too, and what was chosen stays', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/guests/291?do=migrate')
  const dialog = page.getByRole('dialog', { name: /^Migrate / })
  await dialog.getByRole('tab', { name: 'Another cluster' }).click()
  await dialog.getByTestId('move-to-cluster').click()
  await page.getByTestId('to-cluster-lab2').click()
  await dialog.getByTestId('move-to-node').click()
  await page.getByTestId('to-node-lab-a').click()
  await expect(question(page)).toBeVisible()
  await shot(page, 'move-question')
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await expect(dialog.getByTestId('move-disks')).toBeVisible()
  await expect(dialog.getByTestId('move-to-node')).toContainText('lab-a')
})

test('the upload dialog: the red line goes once the person is signed in', async ({ page }) => {
  await start(page)
  await page.goto('/c/acme-lab/storage')
  await page.getByTestId('content-upload').click()
  await page.getByTestId('upload-file').setInputFiles({ name: 'tiny-test.iso', mimeType: 'application/octet-stream', buffer: Buffer.alloc(1024, 7) })
  await page.getByTestId('upload-start').click()
  await expect(page.getByTestId('upload-error')).toHaveText('Sign in to Proxmox first. Nothing was sent.')
  await act(question(page)).click()
  await expect(question(page)).toHaveCount(0)
  await expect(page.getByTestId('upload-error')).toHaveCount(0)
  await expect(page.getByTestId('upload-filename')).toHaveValue('tiny-test.iso')
})

for (const [theme, size] of [['light', null], ['dark', null], ['light', PHONE], ['dark', PHONE]]) {
  test(`the three places: ${theme}${size ? ', phone' : ''}, axe, nothing sideways`, async ({ page }) => {
    if (size) await page.setViewportSize(size)
    await setTheme(page, theme)
    for (const [state, query] of [['not-read', undefined], ['part', `${SIGNED_IN}&then=part`]]) {
      await start(page, query)
      for (const [i, place] of Object.keys(PLACES).entries()) {
        const at = await open(page, place)
        await expect(line(at)).toBeVisible()
        await axe(page)
        expect(await sideways(page)).toBeLessThanOrEqual(0)
        await line(at).scrollIntoViewIfNeeded()
        await shot(page, `${['backups', 'restore-list', 'guest'][i]}-${state}-${theme}${size ? '-phone' : ''}`)
      }
    }
  })
}
