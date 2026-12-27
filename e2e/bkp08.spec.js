// SPDX-License-Identifier: AGPL-3.0-or-later
// BKP-08: "Deleted guests with kept backups" with the copies on the backup servers. The answers are the contract's example
// and what the route says on the API tests' mock backup server: 250 is in vault and in its copy, 260 only in the copy.
import AxeBuilder from '@axe-core/playwright'
import { AT, answer, backupsOf, copies } from './bkp03-data.mjs'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const env = (data) => ({ json: { data, fetched_at: AT, stale: false } })
async function open(page, d, c, role = 'admin') {
  await page.goto(`/__mock/session?role=${role}&task_ms=600`)
  await page.goto('/__mock/clusters?set=two')
  await page.unrouteAll()
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(d)))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), (r) => r.fulfill(c.configured === undefined ? c : env(c)))
  await page.goto('/c/acme-lab/backups')
  await expect(page.getByTestId('backups-page')).toBeVisible()
  await expect(page.getByTestId('copies-loading')).toHaveCount(0)
}
const FAIL = { status: 503, json: { error: 'cluster_unreachable' } }
const rows = (page) => page.getByTestId('backups-deleted-row').evaluateAll((els) => els.map((e) => `${e.dataset.type}/${e.dataset.vmid}`))
const row = (page, vmid) => page.locator(`[data-testid=backups-deleted-row][data-vmid="${vmid}"]`)
const cells = (page, vmid) => row(page, vmid).getByRole('cell')
const chips = (loc) => loc.locator('[data-tone]').evaluateAll((els) => els.map((e) => `${e.textContent}/${e.dataset.tone}`))
const noneDeleted = () => ({ ...backupsOf(), deleted: [] })
const NONE = 'None: every backup belongs to a guest of this cluster.'
const NONE_READ = 'None: every backup belongs to a guest of this cluster, on the storages that Proxmox read.'

test('one row for each deleted guest: where its backups are, and how many restore points each place has', async ({ page }) => {
  await open(page, backupsOf(), copies())
  expect(await rows(page)).toEqual(['vm/250', 'vm/260'])
  await expect(row(page, 250).getByRole('rowheader')).toHaveText('intra1was VM 250')
  await expect(cells(page, 250)).toHaveText(['2026-11-13 19:05 UTC', '4 d 15 h 15 m', '11.2 GiB', 'vaultVerified', '3 · since 11 Nov', 'Yes', 'Restore…Restores the newest backup to a new VM.', 'OffsiteSyncedNot verified', '3 · since 11 Nov'])
  await expect(row(page, 260).getByRole('rowheader')).toHaveText('Name unknownwas VM 260')
  await expect(cells(page, 260).nth(0)).toHaveText('2026-11-12 19:06 UTC')
  await expect(cells(page, 260).nth(2)).toHaveText('—')
  await expect(row(page, 260).getByTestId('copy-line')).toHaveText(['vaultNo backup', 'OffsiteOnly hereNot verified'])
  expect(await chips(row(page, 260))).toEqual(['No backup/none', 'Only here/none', 'Not verified/none'])
  await expect(cells(page, 260).last()).toHaveText('2 · since 11 Nov')
  await expect(page.getByTestId('backups-deleted').getByRole('columnheader')).toHaveText(['Guest', 'Last backup', 'Age', 'Size', 'Copies', 'Restore points', 'Encrypted', 'Restore'])
  // each line's restore points are beside it
  const tops = await row(page, 250).getByTestId('copy-line').evaluateAll((els) => els.map((e) => [e.getBoundingClientRect().top, e.nextElementSibling.getBoundingClientRect().top]))
  for (const [a, b] of tops) expect(a).toBe(b)
})

test('Restore: as before for what Proxmox lists, off with the reason for what is only in a copy', async ({ page }) => {
  await open(page, backupsOf(), copies())
  const off = row(page, 260).getByTestId('deleted-restore')
  await expect(off).toHaveAttribute('aria-disabled', 'true')
  await expect(off).toHaveAccessibleDescription(/^This cluster has no storage on Offsite/)
  await expect(row(page, 260).getByTestId('deleted-restore-reason')).toHaveText('This cluster has no storage on Offsite')
  await off.click({ force: true })
  await expect(page.getByRole('dialog')).toHaveCount(0)
  await row(page, 250).getByTestId('deleted-restore').click()
  await expect(page.getByRole('dialog', { name: 'Restore backup' })).toContainText('backup-a:backup/vm/250/x')
})

test('rows from Proxmox only, from the copies only, and none', async ({ page }) => {
  await open(page, backupsOf(), copies((c) => { c.deleted = [] }))
  expect(await rows(page)).toEqual(['vm/250'])
  await open(page, noneDeleted(), copies())
  expect(await rows(page)).toEqual(['vm/250', 'vm/260'])
  await expect(row(page, 250).getByTestId('deleted-restore-reason')).toHaveText('Proxmox does not list this backup')
  await open(page, noneDeleted(), copies((c) => { c.deleted = [] }))
  await expect(page.getByTestId('deleted-none')).toHaveText(NONE)
  await expect(page.getByTestId('backups-deleted')).toHaveCount(0)
})

for (const [what, c, line] of [
  ['the answer says that it is not known', () => copies((x) => { x.deleted = null }), 'OffsiteUnknownThe answer about the copies does not name the deleted guests'],
  ['an older API without the key', () => copies((x) => { delete x.deleted }), 'OffsiteUnknownThe answer about the copies does not name the deleted guests'],
  ['no backup server, says an older API without the key', () => { const { deleted, ...c } = answer('not_configured'); return c }, 'CopiesUnknown'],
  ['the second answer fails', () => FAIL, 'CopiesUnknown'],
  ['the server is down', () => answer('down'), 'Backup server ACopies unknownThe backup server does not answer'],
]) {
  test(`${what}: Proxmox's row and figures stay, the copies are unknown, and "none" is said only of what Proxmox read`, async ({ page }) => {
    await open(page, backupsOf(), c())
    expect(await rows(page)).toEqual(['vm/250'])
    await expect(row(page, 250).getByTestId('copy-line')).toHaveText([/^vault.*VerifiedEncrypted/, line])
    await expect(row(page, 250)).toContainText('2026-11-13 19:05 UTC')
    await expect(cells(page, 250).nth(4)).toHaveText(/^3/)
    await expect(cells(page, 250).last()).toHaveText('Unknown')
    await open(page, noneDeleted(), c())
    await expect(page.getByTestId('deleted-none')).toHaveText(NONE_READ)
  })
}

test('no backup server: the list looks like the Guests table, with no word about copies', async ({ page }) => {
  await open(page, backupsOf(), answer('not_configured'))
  await expect(row(page, 250).getByTestId('copy-line')).toHaveText(['vault on 10.20.0.44VerifiedEncrypted'])
  await expect(cells(page, 250).nth(4)).toHaveText('3')
  await expect(page.locator('[data-testid=backups-guest][data-vmid="205"]').getByTestId('copy-line')).toHaveText(['vault on 10.20.0.44VerifiedEncrypted'])
  await expect(page.getByTestId('deleted-unknown')).toHaveCount(0)
})

test('no backup server, and a storage of Proxmox was not read: there may be more, still with no word about copies', async ({ page }) => {
  await open(page, { ...backupsOf(), errors: [{ node: 'node2', storage: 'local', error: 'it did not answer' }] }, answer('not_configured'))
  await expect(page.getByTestId('deleted-unknown')).toHaveText('Not everything was read: there may be more.')
  await expect(row(page, 250).getByTestId('copy-line')).toHaveCount(1)
})

for (const [which, lines] of [['backup-copies', ['vault on 10.20.0.44VerifiedEncrypted', 'CopiesUnknown']], ['backups', ['vault on 10.20.0.44VerifiedEncrypted']]]) {
  test(`no backup server, then a refresh of /cluster/${which} fails: there may be more`, async ({ page }) => {
    await page.clock.install()
    await open(page, backupsOf(), answer('not_configured'))
    await expect(page.getByTestId('deleted-unknown')).toHaveCount(0)
    await page.route((u) => u.pathname.endsWith(`/cluster/${which}`), (r) => r.fulfill(FAIL))
    await page.clock.runFor(10 * 60_000)
    await expect(page.getByTestId('deleted-unknown')).toHaveText('Not everything was read: there may be more.')
    await expect(row(page, 250).getByTestId('copy-line')).toHaveText(lines)
  })
}

test('while the copies are still read they are unknown', async ({ page }) => {
  let go
  const held = new Promise((r) => { go = r })
  await page.goto('/__mock/session?role=viewer&task_ms=600')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(env(backupsOf())))
  await page.route((u) => u.pathname.endsWith('/cluster/backup-copies'), async (r) => { await held; await r.fulfill(env(copies())) })
  await page.goto('/c/acme-lab/backups')
  await expect(row(page, 250).getByTestId('copy-line')).toHaveText(['vault on 10.20.0.44VerifiedEncrypted', 'CopiesUnknown'])
  go()
  await expect(row(page, 250).getByTestId('copy-line')).toHaveText(['vaultVerified', 'OffsiteSyncedNot verified'])
  await expect(row(page, 260)).toBeVisible()
})

test('Proxmox\'s backups could not be read: what the copies say is listed, and that there may be more', async ({ page }) => {
  const d = { ...noneDeleted(), known: false, why: 'Backups are listed with the ops token, which this cluster does not have', guests: backupsOf().guests.map((g) => ({ ...g, last: null, count: 0, late: false })) }
  await open(page, d, copies())
  await expect(page.getByTestId('deleted-unknown')).toHaveText('What Proxmox lists is unknown: there may be more.')
  expect(await rows(page)).toEqual(['vm/250', 'vm/260'])
  await expect(row(page, 260).getByTestId('deleted-restore')).toHaveAttribute('aria-disabled', 'true')
  await expect(row(page, 260).getByTestId('copy-line')).toHaveText(['vaultNo backup', 'OffsiteNot in sourceNot verified'])
  await expect(row(page, 250).getByTestId('deleted-restore-reason')).toHaveText('What Proxmox lists is unknown')
  await open(page, d, copies((c) => { c.deleted = [] }))
  await expect(page.getByTestId('deleted-unknown')).toHaveText('Unknown while the backups cannot be read.')
})

test('"Only here" and "Not in source": one row of each, both without a colour', async ({ page }) => {
  const c = copies((x) => {
    const [guest] = structuredClone(x.deleted.slice(1))
    x.deleted.push({ ...guest, vmid: 270 })
  })
  const local = { ...backupsOf().deleted[0], vmid: 270, name: 'lab1', count: 1, storage: 'local', last: { ...backupsOf().deleted[0].last, volid: 'local:backup/vzdump-qemu-270-x.vma.zst', location: 'local' } }
  await open(page, { ...backupsOf(), deleted: [...backupsOf().deleted, local] }, c)
  expect(await chips(row(page, 260))).toEqual(['No backup/none', 'Only here/none', 'Not verified/none'])
  await expect(row(page, 270).getByTestId('copy-line')).toHaveText([/^local/, 'vaultNo backup', 'OffsiteNot in sourceNot verified'])
  expect((await chips(row(page, 270))).slice(-3)).toEqual(['No backup/none', 'Not in source/none', 'Not verified/none'])
  await expect(page.getByTestId('deleted-unknown')).toHaveCount(0)
})

for (const [what, d, c] of [
  ['a copy', backupsOf(), answer('copy_forbidden')], ['a whole server', backupsOf(), answer('second_down')], ['the copies', backupsOf(), FAIL],
  ['one of Proxmox\'s storages', { ...backupsOf(), errors: [{ node: 'node2', storage: 'local', error: 'it did not answer' }] }, copies()],
]) {
  test(`${what} not read: the list says that there may be more, and nothing is "Only here"`, async ({ page }) => {
    await open(page, d, c)
    await expect(row(page, 250)).toBeVisible()
    await expect(page.getByTestId('deleted-unknown')).toHaveText('Not everything was read: there may be more.')
    await expect(page.getByTestId('backups-deleted')).not.toContainText('Only here')
  })
}

test('a refresh that fails takes "Only here" back', async ({ page }) => {
  await page.clock.install()
  await open(page, backupsOf(), copies())
  await expect(row(page, 260)).toContainText('Only here')
  await page.route((u) => u.pathname.endsWith('/cluster/backups'), (r) => r.fulfill(FAIL))
  await page.clock.runFor(10 * 60_000)
  await expect(page.getByTestId('backups-refresh-failed')).toBeVisible()
  await expect(row(page, 260)).toContainText('Not in source')
  await expect(page.getByTestId('deleted-unknown')).toHaveText('Not everything was read: there may be more.')
})

test('a VM and a container of one number: two buttons with two names, and no word about Proxmox\'s list', async ({ page }) => {
  await open(page, { ...backupsOf(), deleted: [{ ...backupsOf().deleted[0], name: null }] }, copies((c) => { c.deleted.unshift({ ...structuredClone(c.deleted[0]), type: 'ct' }) }))
  expect(await rows(page)).toEqual(['ct/250', 'vm/250', 'vm/260'])
  await expect(page.getByRole('button', { name: 'Restore guest (250), VM', exact: true })).toHaveCount(1)
  await expect(page.getByRole('button', { name: 'Restore guest (250), CT', exact: true })).toHaveAccessibleDescription(/^This cluster cannot restore it from here/)
})

test('a copy that another cluster fills too: unknown with the reason, and "none" is not said of it', async ({ page }) => {
  await open(page, backupsOf(), answer('copy_shared'))
  expect(await rows(page)).toEqual(['vm/250'])
  await expect(row(page, 250).getByTestId('copy-line').last()).toHaveText(/^OffsiteUnknownSync job other-to-s3 fills this copy/)
  await open(page, noneDeleted(), { ...answer('copy_shared'), deleted: [] })
  await expect(page.getByTestId('deleted-none')).toHaveText(NONE_READ)
})

test('deleted guests are in no summary, no count and no problem', async ({ page }) => {
  const seen = async (d, c) => {
    await open(page, d, c)
    const summary = await page.getByTestId('backups-summary').innerText()
    await page.getByTestId('problems-only').click()
    return [summary, await page.getByTestId('guests-count').innerText(), await page.getByTestId('backups-guests').innerText()]
  }
  const bad = copies((c) => { Object.assign(c.deleted[0].copies[1], { state: 'missing', behind: 3, count: 0, first: null, last: null, encrypted: null }); c.deleted[1].copies[1].verified = 'failed' })
  expect(await seen(backupsOf(), bad)).toEqual(await seen(noneDeleted(), copies((c) => { c.deleted = [] })))
})

test('colour only for a state', async ({ page }) => {
  await open(page, backupsOf(), copies((c) => { Object.assign(c.deleted[0].copies[1], { state: 'behind', behind: 2, count: 1 }); c.deleted[1].copies[1].verified = 'failed' }))
  expect(await chips(row(page, 250))).toEqual(['Verified/good', 'Behind 2/warn', 'Not verified/none'])
  expect(await chips(row(page, 260))).toEqual(['No backup/none', 'Only here/none', 'Verify failed/bad'])
})

for (const theme of ['light', 'dark']) {
  test(`accessible; on a phone the table scrolls by itself, with the keyboard too (${theme})`, async ({ page }) => {
    await setTheme(page, theme)
    const axe = async () => (await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze()).violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(' ')).join(', ')}`)
    await open(page, backupsOf(), copies())
    expect(await axe()).toEqual([])
    await page.setViewportSize({ width: 390, height: 844 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBeLessThanOrEqual(0)
    const region = page.getByRole('region', { name: /^Deleted guests \(scrolls/ })
    await region.focus()
    await page.keyboard.press('ArrowRight')
    await expect.poll(() => region.evaluate((el) => el.scrollLeft)).toBeGreaterThan(0)
    await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Restore intra1 (250)' })).toBeFocused()
    await page.keyboard.press('Tab')
    await expect(page.getByRole('button', { name: 'Restore guest (260)' })).toBeFocused()
    await expect(page.getByRole('button', { name: 'Restore guest (260)' })).toBeInViewport()
    expect(await axe()).toEqual([])
  })
}
