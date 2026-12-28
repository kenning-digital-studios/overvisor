// SPDX-License-Identifier: AGPL-3.0-or-later
// FW-01 phase 2, UI half: the tests of an independent review. A test with the number of
// a finding failed until that was fixed.
import AxeBuilder from '@axe-core/playwright'
import { expect, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
const TAB = '/c/acme-lab/guests/251/firewall'
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

const hook = (page, q) => page.request.get(`/__mock/firewall?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
async function start(page, more = [], role = 'admin') {
  await page.goto(`/__mock/session?role=${role}`)
  await hook(page, 'guard=ok&vmid=251&contract=1')
  for (const q of more) await hook(page, q)
  await page.goto(TAB)
  await expect(page.getByTestId('vm-firewall')).toBeVisible()
}
const submit = (page) => page.getByTestId('fw-submit')
const dialog = (page) => page.getByRole('dialog')
const ready = (page) => expect(submit(page)).not.toHaveAttribute('aria-disabled', 'true')
const blocked = (page) => expect(submit(page)).toHaveAttribute('aria-disabled', 'true')
async function pick(page, menu, action) {
  await page.getByRole('button', { name: `${menu}: actions`, exact: true }).click()
  await page.getByTestId(`fw-do-${action}`).click()
  await expect(dialog(page)).toBeVisible()
}

test.describe('one request, the one that was checked', () => {
  test('a double click, more clicks and Enter during a slow answer send one write', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 0', 'down')
    await ready(page)
    let sent = 0
    await page.route('**/rules/0/move', async (r) => { sent++; await new Promise((ok) => setTimeout(ok, 700)); await r.continue() })
    await submit(page).dblclick()
    await submit(page).dispatchEvent('click')
    await page.keyboard.press('Enter')
    await expect(dialog(page)).toHaveCount(0)
    expect(sent).toBe(1)
    expect(await writes(page)).toHaveLength(1)
  })

  test('nothing is sent while a check runs, and the late answer to an older question does not count', async ({ page }) => {
    await start(page)
    const asked = []
    let answered = false
    await page.route('**/firewall/check', async (r) => {
      const { name } = r.request().postDataJSON()
      asked.push(name)
      if (name === 'slow') await new Promise((ok) => setTimeout(ok, 1500))
      await r.continue()
      if (name === 'slow') answered = true
    })
    await page.getByTestId('fw-add-alias').click()
    await page.getByTestId('fw-f-cidr').fill('10.20.0.90')
    await page.getByTestId('fw-f-name').fill('slow')
    await expect.poll(() => asked).toContain('slow')
    await page.keyboard.press('Enter')
    await submit(page).click({ force: true })
    await page.getByTestId('fw-f-name').fill('balancer') // taken
    await expect(page.getByTestId('fw-field-error')).toBeVisible()
    await expect.poll(() => answered).toBe(true)
    await page.waitForTimeout(300)
    await blocked(page)
    expect(await writes(page)).toEqual([])
  })

  for (const [name, steps] of [['Add rule', null], ['Move down', 2], ['Turn off', 3], ['Delete', 4]]) {
    test(`Enter held down from the control on changes nothing: ${name}`, async ({ page }) => {
      await start(page)
      if (!steps) await page.getByTestId('fw-add-rule').focus()
      else {
        await page.getByRole('button', { name: 'Rule 1: actions' }).focus()
        if (steps === 2) await page.getByRole('button', { name: 'Rule 0: actions' }).focus()
        await page.keyboard.press('Enter')
        await expect(page.getByTestId('fw-do-edit')).toBeFocused()
        for (let i = 0; i < steps; i++) await page.keyboard.press('ArrowDown')
      }
      for (let i = 0; i < 30; i++) { await page.keyboard.down('Enter'); await page.waitForTimeout(35) }
      await page.keyboard.up('Enter')
      await page.waitForTimeout(200)
      expect(await writes(page)).toEqual([])
    })
  }
})

test.describe('F1: Proxmox saved it, but no answer came back', () => {
  for (const [what, menu, action, url] of [['a new rule', null, null, '**/firewall/rules'], ['a move', 'Rule 0', 'down', '**/rules/*/move']]) {
    for (const how of ['504 write_uncertain', 'connection lost']) {
      test(`${what}, ${how}: the dialog still says so, and does not offer the same change again`, async ({ page }) => {
        await start(page, ['vmid=251&elsewhere=insert'])
        if (menu) await pick(page, menu, action)
        else await page.getByTestId('fw-add-rule').click()
        await ready(page)
        await page.route(url, async (r) => {
          await r.fetch() // it is saved
          if (how === 'connection lost') await r.abort()
          else await r.fulfill({ status: 504, json: { error: 'write_uncertain', detail: 'The request reached Proxmox but no answer came back.' } })
        }, { times: 1 })
        await submit(page).click()
        await expect.poll(async () => (await writes(page)).length).toBe(1)
        await page.waitForTimeout(1200) // the page reads the firewall again, and the dialog asks for a new check
        await submit(page).click({ force: true, timeout: 1000 }).catch(() => {}) // the person tries again
        await page.waitForTimeout(400)
        expect(await writes(page), 'the change was made twice').toHaveLength(1)
        await expect(page.getByTestId('fw-refusal')).toBeVisible()
      })
    }
  }
})

test.describe('refusals', () => {
  for (const [what, change] of [['a macro', (p) => p.getByTestId('fw-f-macro').selectOption('SSH')], ['a group', async (p) => { await p.getByTestId('fw-f-type').selectOption('group'); await p.getByTestId('fw-f-group').selectOption('webservers') }]]) {
    test(`F2: a rule with an ICMP type becomes ${what}: the refusal is somewhere in the dialog`, async ({ page }) => {
      await start(page, ['vmid=251&elsewhere=icmp&pos=1'])
      await pick(page, 'Rule 1', 'edit')
      await change(page)
      await expect(submit(page)).toHaveAccessibleDescription('Refused: see the reason above.')
      await expect(dialog(page)).toContainText('this rule has an ICMP type', { timeout: 1500 })
    })
  }

  test('F5: while the state is read again after 409 changed, the refused request cannot be sent once more', async ({ page }) => {
    await start(page)
    const old = await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()
    await page.route('**/vms/node1/251/firewall', (r) => r.fulfill({ json: old })) // the API's own copy, up to 10 s old
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-dhcp').selectOption('on')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=options')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toContainText('It is being read again.')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true', { timeout: 1500 })
  })

  test('F6: the guest becomes read only while a dialog is open: its button goes off too', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    await page.clock.runFor(1000)
    await ready(page)
    await hook(page, 'vmid=251&case=console')
    await page.clock.runFor(61_000)
    await expect(page.getByTestId('fw-blocked')).toContainText('Overvisor runs on this guest')
    await expect(submit(page)).toHaveAttribute('aria-disabled', 'true', { timeout: 1500 })
  })

  test('F8: a name typed for one state of the firewall does not confirm another', async ({ page }) => {
    await start(page, ['vmid=251&elsewhere=open-policy'])
    await page.getByTestId('fw-edit-options').click()
    await page.getByTestId('fw-opt-policy_in').selectOption('DROP')
    await page.getByTestId('fw-confirm').fill('web1')
    await ready(page)
    await hook(page, 'vmid=251&elsewhere=options')
    await submit(page).click()
    await expect(page.getByTestId('fw-changed')).toContainText('The values below are the current ones')
    await expect(page.getByTestId('fw-confirm')).toBeVisible()
    await expect(page.getByTestId('fw-confirm')).toHaveValue('', { timeout: 1500 })
  })

  test('the guest is gone while a dialog is open: the dialog goes, nothing is sent', async ({ page }) => {
    await page.clock.install()
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    const cut = (rows) => rows.filter((r) => r.vmid !== 251)
    await page.route((u) => u.pathname.endsWith('/cluster/resources'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: cut(b.data) } }) })
    await page.route((u) => u.pathname.endsWith('/live'), async (r) => { const b = await (await r.fetch()).json(); await r.fulfill({ json: { ...b, data: { ...b.data, cluster_resources: cut(b.data.cluster_resources) } } }) })
    await page.clock.runFor(65_000)
    await expect(dialog(page)).toHaveCount(0)
    await expect(page.getByText('No guest with ID 251')).toBeVisible()
    expect(await writes(page)).toEqual([])
  })
})

for (const role of ['viewer', 'admin-nowrites']) {
  test(`read only (${role}): no key and no link opens anything`, async ({ page }) => {
    await start(page, [], role)
    let sent = 0
    page.on('request', (r) => { if (r.method() !== 'GET') sent++ })
    const buttons = page.getByTestId('vm-firewall').getByRole('button').filter({ hasNotText: 'Not active only' })
    const n = await buttons.count()
    expect(n).toBe(15)
    for (let i = 0; i < n; i++) {
      await buttons.nth(i).focus()
      for (const key of ['Enter', 'Space', 'ArrowDown', 'ArrowUp']) await page.keyboard.press(key)
      await expect(page.locator('dialog[open], [role=menu]')).toHaveCount(0)
    }
    for (const q of ['?edit=options', '?op=rule_add', '#fw-add-rule']) {
      await page.goto(TAB + q)
      await expect(page.getByTestId('fw-blocked')).toBeVisible()
      await expect(dialog(page)).toHaveCount(0)
    }
    expect(sent).toBe(0)
  })
}

test.describe('text from Proxmox and from people', () => {
  const EVIL = '<img src=x onerror="window.__ran=1"><b>bold</b> '
  const cutOff = (page) => page.evaluate(() => {
    const d = document.querySelector('dialog[open]')
    const box = d.getBoundingClientRect()
    return [...d.querySelectorAll('button')].map((b) => [b.getAttribute('aria-label') ?? b.textContent, b.getBoundingClientRect()]).filter(([, r]) => r.left < box.left || r.right > box.right).map(([t]) => t)
  })
  for (const width of [320, 1440]) {
    test(`markup and long words stay text and inside the dialog, ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 })
      await start(page)
      const long = 'W'.repeat(200)
      await page.route((u) => u.pathname.endsWith('/vms/node1/251/firewall'), async (r) => {
        const b = await (await r.fetch()).json()
        b.data.rules[1] = { ...b.data.rules[1], macro: null, comment: EVIL + long, source: Array.from({ length: 32 }, (_, i) => `2001:db8:aaaa:bbbb:cccc:dddd:eeee:${1000 + i}`).join(',') }
        await r.fulfill({ json: b })
      })
      await page.route('**/firewall/check', (r) => r.fulfill({ status: 502, json: { error: 'pve_refused', upstream_status: 500, detail: EVIL + long, errors: { [`k${long}`]: EVIL } } }))
      await page.reload()
      await pick(page, 'Rule 1', 'delete')
      await expect(page.getByTestId('fw-refusal-why')).toContainText('<img src=x')
      await page.getByTestId('fw-refusal-fix').scrollIntoViewIfNeeded()
      await expect(page.getByTestId('fw-refusal-fix')).toBeInViewport()
      expect(await cutOff(page)).toEqual([])
      expect(await page.evaluate(() => [window.__ran ?? null, document.documentElement.scrollWidth > innerWidth])).toEqual([null, false])
    })

    test(`F3: the longest name an alias can have leaves the dialog's buttons in sight, ${width} px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 844 })
      await start(page)
      const name = `a${'m'.repeat(63)}`
      const { digest } = (await (await page.request.get('/api/v1/vms/node1/251/firewall')).json()).data.aliases[0]
      const made = await page.request.post('/api/v1/vms/node1/251/firewall/aliases', { headers: { 'X-Overvisor-Intent': '1' }, data: { digest, name, cidr: '10.20.0.90' } })
      expect(made.status()).toBe(200)
      await page.reload()
      await pick(page, `Alias ${name}`, 'delete')
      expect(await cutOff(page)).toEqual([])
    })
  }
})

test.describe('F7: the keyboard keeps its place', () => {
  const lost = (page) => page.evaluate(() => document.activeElement === document.body)
  test('after a rule was deleted', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    await ready(page)
    await submit(page).focus()
    await page.keyboard.press('Enter')
    await expect(dialog(page)).toHaveCount(0)
    await expect(page.getByTestId('fw-rule')).toHaveCount(1)
    await page.waitForTimeout(300)
    expect(await lost(page)).toBe(false)
  })
  test('after a write that was refused', async ({ page }) => {
    await start(page)
    await pick(page, 'Rule 1', 'delete')
    await ready(page)
    await hook(page, 'fail=refuse')
    await submit(page).focus()
    await page.keyboard.press('Enter')
    await expect(page.getByTestId('fw-refusal')).toBeVisible()
    await page.waitForTimeout(300)
    expect(await lost(page)).toBe(false)
  })
  test('after Check again, which goes when it was used', async ({ page }) => {
    await start(page, ['vmid=251&case=locked'])
    await pick(page, 'Rule 1', 'delete')
    await expect(page.getByTestId('fw-check-again')).toBeVisible()
    await hook(page, 'vmid=251&case=none')
    await page.getByTestId('fw-check-again').focus()
    await page.keyboard.press('Enter')
    await ready(page)
    expect(await lost(page)).toBe(false)
  })
})

test('final review: when the list of guests cannot be refreshed, no guest is green and the row counts nothing', async ({ page }) => {
  await page.clock.install()
  await page.goto('/__mock/session?role=viewer')
  await page.goto('/c/acme-lab/network')
  const tones = () => page.getByTestId('fw-guest').getByTestId('fw-chip').evaluateAll((all) => [...new Set(all.map((c) => c.dataset.tone))])
  await expect.poll(tones).toContain('good')
  await page.route('**/firewall/guests', (r) => r.fulfill({ status: 503, json: { error: 'cluster_unreachable' } }))
  await page.clock.runFor(65_000)
  await expect.poll(tones).toEqual(['unknown'])
  await expect(page.locator('[data-testid=fw-levels] tr', { hasText: 'Guests' }).getByRole('rowheader')).toHaveText('Guests (the list is old)')
})

// The test in firewall-write.spec.js runs axe at 1440 px only; below 640 px the facts are laid out differently.
const LOOKS = [
  ['options', (p) => p.getByTestId('fw-edit-options').click()], ['add rule', async (p) => { await p.getByTestId('fw-add-rule').click(); await p.getByTestId('fw-f-proto').selectOption('tcp'); await p.getByTestId('fw-f-dport').fill('99999') }],
  ['move', (p) => pick(p, 'Rule 0', 'down')], ['turn off', (p) => pick(p, 'Rule 1', 'toggle')], ['delete alias', (p) => pick(p, 'Alias spare', 'delete')], ['add entry', (p) => pick(p, 'IP set zspare', 'add-entry')],
  ['refused', async (p) => { await hook(p, 'vmid=251&case=agent'); await pick(p, 'Rule 1', 'delete') }],
  ['name typed', async (p) => { await hook(p, 'vmid=251&case=none&elsewhere=one-rule'); await p.reload(); await pick(p, 'Rule 0', 'delete'); await p.getByTestId('fw-confirm').fill('web1') }],
]
for (const theme of ['light', 'dark']) for (const width of [320, 390, 768]) {
  test(`axe finds nothing in the dialogs: ${theme}, ${width} px`, async ({ page }) => {
    test.setTimeout(90_000)
    await setTheme(page, theme)
    await page.setViewportSize({ width, height: 844 })
    await start(page)
    for (const [name, open] of LOOKS) {
      await open(page)
      await expect(dialog(page).getByText('Checking…')).toHaveCount(0)
      if (name === 'add rule') await expect(page.getByTestId('fw-field-error')).toBeVisible()
      await page.waitForTimeout(200) // colours change over 150 ms
      expect((await new AxeBuilder({ page }).include('dialog').analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`), name).toEqual([])
      await page.getByTestId('fw-cancel').click()
      await expect(dialog(page)).toHaveCount(0)
    }
  })
}
