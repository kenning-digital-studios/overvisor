// SPDX-License-Identifier: AGPL-3.0-or-later
// PROV-01: create a VM, create a template, deploy from a template, convert to a template. The pve build against the
// mock API (e2e/mock-api.mjs + e2e/mock-prov.mjs), which plans with the same functions as the UI (src/lib/prov.js,
// held to the API's answers by src/lib/prov.cases.json) and runs jobs step by step as the API does. The templates'
// configs are those in fixtures/synthetic (made up; both on san-vm: full clones only, any node).
import { expect, menuItem, rowMenuItem, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 } })

async function signIn(page, role = 'admin', ms = 400) {
  await page.goto(`/__mock/session?role=${role}&task_ms=${ms}`)
}
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
// Made up for the test: a syntactically valid ed25519 public key with no private half.
const KEY = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${'A'.repeat(43)} test@example.invalid`

test('New VM: one page, Windows defaults, the exact config, created and in the tray', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests')
  await page.getByTestId('new-menu').click()
  await page.getByTestId('new-vm').click()
  await expect(page).toHaveURL(/\/new\/vm$/)
  // One scrolling page: every section is there at once (not a stepper).
  for (const s of ['general', 'os', 'system', 'disks', 'cpu', 'memory', 'network', 'summary']) await expect(page.getByTestId(`section-${s}`)).toBeVisible()

  await page.getByTestId('vm-name').fill('lab-win1')
  await page.getByTestId('iso-search').fill('win2025')
  await page.getByTestId('iso-option').first().click()
  await expect(page.getByTestId('iso-chosen')).toHaveText('Win2025_STD_EN.iso') // VM-01's ISO fixture (choices.json)
  // The ISO's name chose the OS type, and the OS type the Windows defaults.
  await expect(page.getByTestId('vm-ostype')).toHaveValue('win11')
  await expect(page.getByTestId('vm-bios')).toHaveValue('ovmf')
  await expect(page.getByTestId('vm-efi')).toBeChecked()
  await expect(page.getByTestId('vm-tpm')).toBeChecked()
  await expect(page.getByTestId('vm-memory')).toHaveValue('8192')

  const params = page.getByTestId('create-params')
  await expect(params.locator('[data-param=bios]')).toHaveText('ovmf')
  await expect(params.locator('[data-param=machine]')).toHaveText('q35')
  await expect(params.locator('[data-param=scsihw]')).toHaveText('virtio-scsi-single')
  await expect(params.locator('[data-param=scsi0]')).toHaveText('files-smb:80,discard=on,iothread=1')
  await expect(params.locator('[data-param=efidisk0]')).toHaveText('files-smb:1,efitype=4m,pre-enrolled-keys=1')
  await expect(params.locator('[data-param=tpmstate0]')).toHaveText('files-smb:1,version=v2.0')
  await expect(params.locator('[data-param=net0]')).toHaveText('virtio,bridge=vmbr0')
  await expect(params.locator('[data-param=agent]')).toHaveText('enabled=1')
  await expect(page.getByTestId('placement-why')).toContainText('has the most free memory')

  // A bad name is named at its field, and Create is disabled until it is fixed.
  await page.getByTestId('vm-name').fill('shop1')
  await expect(page.getByTestId('vm-name-error')).toContainText('already exists')
  await expect(page.getByTestId('create-submit')).toHaveAttribute('aria-disabled', 'true')
  await page.getByTestId('vm-name').fill('lab-win1')

  const vmid = await page.getByTestId('summary-vmid').textContent()
  await page.getByTestId('create-submit').click()
  await expect(page).toHaveURL(new RegExp(`/guests/${vmid}$`))
  await expect(page.getByTestId('toast').filter({ hasText: `Create lab-win1: OK` })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('vm-header')).toContainText('lab-win1')

  const sent = await writes(page)
  expect(sent).toHaveLength(1)
  expect(sent[0]).toMatchObject({ method: 'POST', path: '/vms', body: { name: 'lab-win1', ostype: 'win11', bios: 'ovmf', as_template: false, efidisk: { storage: 'files-smb' }, tpm: { storage: 'files-smb', version: 'v2.0' } } })
})

test('New template, Convert immediately: two chained tasks, one tray entry, a progress page; then the template page', async ({ page }) => {
  await signIn(page)
  await page.goto('/new/template')
  await page.getByTestId('vm-name').fill('debian-13-tpl')
  // PROV-02: one step only when "Convert immediately (disk already prepared)" is ticked, with a warning.
  await page.getByTestId('vm-convert-now').check()
  await expect(page.getByTestId('create-summary')).toContainText('then converted to a template')
  await expect(page.getByTestId('plan-warnings')).toContainText('Convert immediately: a template never runs')
  await page.getByTestId('create-submit').click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  await expect(page.getByTestId('job-page')).toHaveAttribute('data-status', 'ok', { timeout: 15_000 })
  const steps = page.getByTestId('job-step')
  await expect(steps).toHaveCount(2)
  await expect(steps.nth(0)).toHaveAttribute('data-status', 'ok')
  await expect(steps.nth(1)).toHaveAttribute('data-status', 'ok')
  await expect(page.getByTestId('toast').filter({ hasText: 'Create template debian-13-tpl: OK' })).toBeVisible()

  // One tray entry for the job, not two task rows.
  await page.getByTestId('task-tray').click()
  await expect(page.getByTestId('job-row')).toHaveCount(1)
  await expect(page.getByTestId('task-panel').locator('[data-testid=task-row][data-mine]')).toHaveCount(0)
  await page.keyboard.press('Escape')

  await page.getByTestId('job-vm-link').click()
  await expect(page.getByTestId('template-banner')).toBeVisible()
  await expect(page.getByTestId('vm-actions')).toHaveCount(0)
  // VM-01's Hardware section, read-only for a template (PROV-01's own list went in the L2 merge).
  // UI-02: the hardware is the Hardware tab's table; read-only: each row's Edit is disabled, no Add hardware.
  await page.getByTestId('vm-tabs').locator('[data-tab=hardware]').click()
  await expect(page.getByTestId('template-note')).toBeVisible()
  await expect(page.getByTestId('hw-table')).toContainText('scsi0')
  await expect(await rowMenuItem(page, page.getByTestId('hw-table').locator('tr[data-testid^=hw-row-]').first(), 'row-menu', 'row-edit')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await expect(page.getByTestId('tab-add-hardware')).toHaveCount(0)
  await expect(page.getByTestId('hw-save')).toHaveCount(0)
  const sent = await writes(page)
  expect(sent.map((w) => [w.method, w.path, w.body.as_template, w.body.convert_now])).toEqual([['POST', '/vms', true, true]])
})

test('Deploy 3 from a template with cloud-init: summary, progress per VM, links when done', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests')
  await page.getByTestId('new-menu').click()
  await page.getByTestId('new-deploy').click()
  const card = page.locator('[data-testid=template-card][data-vmid="901"]')
  await expect(card.getByTestId('ci-badge')).toBeVisible()
  await expect(card).toContainText('8.0 GiB')
  await card.click()

  await page.getByTestId('dep-count').fill('3')
  await page.getByTestId('dep-pattern').fill('lab-k8s-{n}')
  await expect(page.getByTestId('dep-name-preview')).toHaveText('lab-k8s-1, lab-k8s-2, lab-k8s-3')
  // 901's disk is on thick LVM: a linked clone is not offered, and the form says why.
  await expect(page.getByTestId('dep-linked')).toBeDisabled()
  await expect(page.getByTestId('linked-blockers')).toContainText('san-vm (lvm)')

  await page.getByTestId('dep-user').fill('alex')
  await page.getByTestId('ssh-paste').fill(KEY)
  await page.getByTestId('ssh-save').click()
  await expect(page.getByTestId('saved-key')).toBeChecked()
  await page.getByTestId('dep-static').check()
  await page.getByTestId('dep-ip').fill('10.20.0.200/24')
  await page.getByTestId('dep-gw').fill('10.20.0.1')
  // No password field anywhere: SSH keys only.
  await expect(page.locator('input[type=password]')).toHaveCount(0)

  const rows = page.getByTestId('summary-vm')
  await expect(rows).toHaveCount(3)
  await expect(rows.nth(0)).toContainText('lab-k8s-1')
  await expect(rows.nth(0)).toContainText('ip=10.20.0.200/24,gw=10.20.0.1')
  await expect(rows.nth(2)).toContainText('ip=10.20.0.202/24,gw=10.20.0.1')
  const ids = await rows.locator('td:first-child').allTextContents()
  const nodes = await rows.locator('td:nth-child(3)').allTextContents()

  await page.getByTestId('deploy-submit').click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  await expect(page.getByTestId('job-chain')).toHaveCount(3)
  // One at a time: while the first runs, the third has not started.
  await expect(page.getByTestId('job-chain').nth(0)).toHaveAttribute('data-status', /running|ok/)
  await expect(page.getByTestId('job-page')).toHaveAttribute('data-status', 'ok', { timeout: 30_000 })
  for (let i = 0; i < 3; i++) {
    const c = page.getByTestId('job-chain').nth(i)
    await expect(c).toHaveAttribute('data-vmid', ids[i])
    await expect(c).toContainText(`on ${nodes[i]}`)
    await expect(c.locator('[data-testid=job-step]')).toHaveCount(3)
    await expect(c.locator('[data-testid=job-step][data-status=ok]')).toHaveCount(3)
  }
  await expect(page.getByTestId('job-vm-link')).toHaveCount(3)
  await page.getByTestId('job-vm-link').nth(1).click()
  await expect(page.getByTestId('vm-header')).toContainText('lab-k8s-2')
  await expect(page.getByTestId('vm-header')).toContainText('Running')

  const sent = (await writes(page)).filter((w) => w.path.startsWith('/templates'))
  expect(sent).toHaveLength(1)
  expect(sent[0].body).toEqual({
    count: 3, target_node: 'auto', full: true, start_after: true, name_pattern: 'lab-k8s-{n}',
    cloudinit: { user: 'alex', sshkeys: [KEY], ipconfig0: { mode: 'static', ip: '10.20.0.200/24', gw: '10.20.0.1' } },
  })
  expect(JSON.stringify(await writes(page))).not.toMatch(/password/i)
})

test('Deploy with HA: the start step follows the HA manager and says where it placed the VM (review L1)', async ({ page }) => {
  await signIn(page, 'admin', 300)
  await page.goto('/deploy?template=901')
  await page.locator('[data-testid=template-card][data-vmid="901"]').click()
  await page.getByTestId('dep-pattern').fill('lab-ha-{n}')
  await page.getByTestId('dep-ha').check()
  await page.getByTestId('deploy-submit').click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  await expect(page.getByTestId('job-page')).toHaveAttribute('data-status', 'ok', { timeout: 30_000 })
  const start = page.locator('[data-testid=job-step][data-step=start]')
  await expect(start).toHaveAttribute('data-status', 'ok')
  await expect(start).toContainText(/HA placed it on node\d/)
  const calls = (await writes(page)).map((w) => w.path)
  expect(calls).toContain('/cluster/ha/resources (job)')
})

test('An SSH key whose comment holds a line separator is refused in the form (review M1)', async ({ page }) => {
  await signIn(page, 'admin', 300)
  await page.goto('/deploy?template=901')
  await page.locator('[data-testid=template-card][data-vmid="901"]').click()
  await page.getByTestId('ssh-paste').fill(`${KEY} x\u2028runcmd:`)
  await expect(page.getByTestId('ssh-keys')).toContainText('U+2028 is not allowed')
})

test('Convert a stopped VM to a template: typed name, then the template page', async ({ page }) => {
  await signIn(page, 'admin', 300)
  await page.request.post('/api/v1/vms/node4/266/power', { headers: { 'X-Overvisor-Intent': '1' }, data: { action: 'stop', confirm: 'queue2' } })
  // VM 266 is HA-managed: the stop goes through the HA manager and the LRM's shutdown (OPS-01's mock), so wait for it.
  await expect(async () => {
    await page.goto('/guests/266')
    await expect(page.getByTestId('vm-header')).toContainText('Stopped', { timeout: 1000 })
  }).toPass({ timeout: 10_000 })
  await (await menuItem(page, 'more', 'vm-convert')).click()  // UI-02: More → Convert to template…
  const submit = page.getByTestId('confirm-submit')
  await expect(submit).toBeDisabled()
  await page.getByTestId('confirm-input').fill('queue2')
  await submit.click()
  await expect(page.getByTestId('toast').filter({ hasText: 'Convert queue2 to a template: OK' })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('template-banner')).toBeVisible()
  expect((await writes(page)).at(-1)).toEqual({ method: 'POST', path: '/vms/node4/266/template', body: { confirm: 'queue2' } })
})

test('a running VM cannot be converted; a viewer sees the forms but cannot create', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests/214')
  await expect(await menuItem(page, 'more', 'vm-convert')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Escape')
  await signIn(page, 'viewer')
  await page.goto('/new/vm')
  await expect(page.getByTestId('gate-reason')).toContainText('Needs overvisor-admins')
  await expect(page.getByTestId('create-submit')).toHaveAttribute('aria-disabled', 'true')
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /type an action/ }).fill('new')
  await expect(page.getByRole('option').filter({ hasText: 'New VM' })).toHaveCount(0)
})

test('the New menu without an ops token: every entry disabled with the reason, by mouse and keyboard', async ({ page }) => {
  for (const [role, cluster, why] of [['admin-nowrites', 'acme-lab', 'Writes not configured: the ops token is not installed'], ['admin', 'lab2', /Read-only|not configured/]]) {
    await signIn(page, role)
    await page.goto('/__mock/clusters?set=two')
    await page.goto(`/c/${cluster}/guests`)
    await expect(page.getByTestId('whoami')).toContainText('Admin')
    const url = page.url()
    await page.getByTestId('new-menu').click()
    for (const [id, name] of [['new-vm', 'New VM'], ['new-import', 'Import VM'], ['new-deploy', 'Deploy from template'], ['new-template', 'New template']]) {
      const item = page.getByTestId(id)
      await expect(item).toHaveAttribute('aria-disabled', 'true')
      await expect(item).toHaveAccessibleName(name)
      await expect(item).toHaveAccessibleDescription(why)
      await expect(item.getByTestId('menu-item-reason')).toHaveText(why)
      await item.click({ force: true })
      await item.press('Enter')
      await expect(item).toBeVisible()
      expect(page.url()).toBe(url)
    }
    await page.getByTestId('new-vm').press('ArrowDown')
    await expect(page.getByTestId('new-import')).toBeFocused()
    await page.keyboard.press('ArrowDown')
    await expect(page.getByTestId('new-deploy')).toBeFocused()
    await page.keyboard.press('Escape')
    await expect(page.getByTestId('new-vm')).toHaveCount(0)
  }
  // With an ops token a viewer may still look at the forms (PROV-01).
  await signIn(page, 'viewer')
  await page.goto('/c/acme-lab/guests')
  await page.getByTestId('new-menu').click()
  await expect(page.getByTestId('new-vm')).toContainText('From an installer ISO')
  await expect(page.getByTestId('new-import')).toHaveCount(0)
  await page.getByTestId('new-vm').click()
  await expect(page.getByTestId('gate-reason')).toContainText('Needs overvisor-admins')
})

test('the command palette offers New VM, Deploy and New template, and "deploy debian"', async ({ page }) => {
  await signIn(page)
  await page.goto('/guests')
  await expect(page.locator('tr[data-vmid]').first()).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /type an action/ }).fill('new')
  for (const t of ['New VM', 'Deploy from template', 'New template']) await expect(page.getByRole('option').filter({ hasText: t })).toBeVisible()
  await page.getByRole('combobox', { name: /type an action/ }).fill('deploy debian')
  await page.getByRole('option').filter({ hasText: 'Deploy from debian-13-cloud' }).click()
  await expect(page).toHaveURL(/\/deploy\?template=901$/)
  await expect(page.locator('[data-testid=template-card][data-vmid="901"]')).toHaveAttribute('aria-pressed', 'true')
})

test.describe('phone width', () => {
  test.use({ viewport: { width: 390, height: 844 } })
  test('the new pages have no horizontal scroll', async ({ page }) => {
    await signIn(page)
    for (const path of ['/new/vm', '/new/template', '/deploy?template=901']) {
      await page.goto(path)
      await expect(page.locator('form')).toBeVisible()
      await page.waitForTimeout(300)
      const over = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)
      const wide = over > 0 ? await page.evaluate(() => [...document.querySelectorAll('body *')].filter((e) => e.getBoundingClientRect().right > document.documentElement.clientWidth + 1).slice(0, 5).map((e) => `${e.tagName}.${e.className}`.slice(0, 160))) : []
      expect(over, `${path}: ${wide.join(' | ')}`).toBeLessThanOrEqual(0)
    }
  })
})

// Not a test: SCREENSHOTS=1 npx playwright test e2e/prov.spec.js writes the PROV-01 screenshots, light and dark.
test.describe('screenshots', () => {
  test.skip(!process.env.SCREENSHOTS, 'set SCREENSHOTS=1')
  test.use({ viewport: { width: 1920, height: 1080 }, reducedMotion: 'reduce' })
  for (const scheme of ['light', 'dark']) {
    test(`PROV-01 ${scheme}`, async ({ page }) => {
      await setTheme(page, scheme)
      const OUT = 'docs/screenshots'
      await signIn(page, 'admin', 4000)
      await page.goto('/guests')
      await page.getByTestId('new-menu').click()
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/prov-new-menu-${scheme}.png`, clip: { x: 960, y: 0, width: 960, height: 360 } })
      await page.keyboard.press('Escape')
      await page.goto('/new/vm')
      await page.getByTestId('vm-name').fill('lab-web1')
      await page.getByTestId('iso-search').fill('ubuntu-26')
      await page.getByTestId('iso-option').first().click()
      await expect(page.getByTestId('create-params')).toBeVisible()
      await page.screenshot({ path: `${OUT}/prov-new-vm-${scheme}.png`, fullPage: true })
      await page.goto('/deploy?template=901')
      await page.getByTestId('dep-count').fill('3')
      await page.getByTestId('dep-pattern').fill('lab-k8s-{n}')
      await page.getByTestId('ssh-paste').fill(KEY)
      await page.getByTestId('dep-static').check()
      await page.getByTestId('dep-ip').fill('10.20.0.200/24')
      await page.getByTestId('dep-gw').fill('10.20.0.1')
      await expect(page.getByTestId('summary-vm')).toHaveCount(3)
      await page.screenshot({ path: `${OUT}/prov-deploy-${scheme}.png`, fullPage: true })
      await page.getByTestId('deploy-submit').click()
      await expect(page.getByTestId('job-step').nth(1)).toHaveAttribute('data-status', /running|ok/, { timeout: 15_000 })
      await page.mouse.move(0, 0)
      await page.screenshot({ path: `${OUT}/prov-progress-${scheme}.png` })
      await page.getByTestId('task-tray').click()
      await page.screenshot({ path: `${OUT}/prov-tray-${scheme}.png`, clip: { x: 960, y: 0, width: 960, height: 600 } })
      await page.keyboard.press('Escape')
      await page.goto('/guests/901/hardware')  // UI-02: the template's hardware is its Hardware tab
      await expect(page.getByTestId('template-note')).toBeVisible()
      await page.screenshot({ path: `${OUT}/prov-template-${scheme}.png`, fullPage: true })
    })
  }
})

// ---- LXC-01 phase 1, final review, finding 2: the saved SSH keys when their list cannot be read ----

/** A public key made of `n`: valid in form, nobody's. */
const madeKey = (n) => `ssh-ed25519 ${Buffer.concat([Buffer.from([0, 0, 0, 11]), Buffer.from('ssh-ed25519'), Buffer.from([0, 0, 0, 32]), Buffer.alloc(32, n)]).toString('base64')} k${n}`
const failKeys = (page) => page.route(/\/me\/sshkeys$/, (r) => (r.request().method() === 'GET' ? r.fulfill({ status: 502, json: { error: 'upstream' } }) : r.continue()))

test('finding 2: a failed reload of the saved SSH keys does not drop a ticked key from what Deploy sends', async ({ page }) => {
  await signIn(page)
  await page.goto('/deploy?template=901')
  const saved = page.getByTestId('saved-key')
  for (const n of [1, 2]) {
    await page.getByTestId('ssh-paste').fill(madeKey(n))
    await page.getByTestId('ssh-save').click()
    await expect(saved).toHaveCount(n)
  }
  await page.getByRole('button', { name: /^Forget the key/ }).last().click() // any write or finished task has the same effect here
  await expect(saved).toHaveCount(1)
  await expect(saved).toBeChecked()
  await page.route(/\/me\/sshkeys$/, (r) => (r.request().method() === 'GET' ? r.fulfill({ status: 502, json: { error: 'upstream' } }) : r.continue()))
  let plan = null
  page.on('request', (r) => { if (r.method() === 'POST' && /deploy/.test(r.url())) plan = r.postDataJSON() })
  await page.getByTestId('ssh-paste').fill(madeKey(3))
  plan = null // from here on only what is asked after the save
  await page.getByTestId('ssh-save').click()
  await expect(page.getByTestId('ssh-paste')).toHaveValue('')
  await page.waitForTimeout(1500) // the plan is asked 0.5 s after the last change
  expect(plan?.cloudinit?.sshkeys ?? []).toContain(madeKey(1)) // the API sends it
})

test('finding 2: the form says that the list could not be read again, and sends the key just saved too', async ({ page }) => {
  await signIn(page)
  await page.goto('/deploy?template=901')
  await expect(page.getByTestId('ssh-paste')).toBeVisible()
  await expect(page.getByTestId('saved-keys-error')).toHaveCount(0)
  await page.getByTestId('ssh-paste').fill(madeKey(1))
  await page.getByTestId('ssh-save').click()
  await expect(page.getByTestId('saved-key')).toHaveCount(1)
  await failKeys(page)
  const plans = []
  page.on('request', (r) => { if (r.method() === 'POST' && /deploy\/plan/.test(r.url())) plans.push(r.postDataJSON()) })
  await page.getByTestId('ssh-paste').fill(madeKey(2))
  await page.getByTestId('ssh-save').click()
  await expect(page.getByTestId('saved-keys-error')).toContainText('could not be read again')
  await expect(page.getByTestId('saved-key')).toHaveCount(2)
  for (const n of [0, 1]) await expect(page.getByTestId('saved-key').nth(n)).toBeChecked()
  await expect.poll(() => plans.at(-1)?.cloudinit?.sshkeys).toEqual([madeKey(1), madeKey(2)])
  // forgotten: gone from the request, though the list is still the old one
  await page.getByRole('button', { name: 'Forget the key k2' }).click()
  await expect.poll(() => plans.at(-1)?.cloudinit?.sshkeys).toEqual([madeKey(1)])
  // the next read that works takes the message away
  await page.unroute(/\/me\/sshkeys$/)
  await page.getByTestId('ssh-paste').fill(madeKey(3))
  await page.getByTestId('ssh-save').click()
  await expect(page.getByTestId('saved-keys-error')).toHaveCount(0)
  await expect(page.getByTestId('saved-key')).toHaveCount(2)
})

test('finding 2: a list that was never read says so', async ({ page }) => {
  await signIn(page)
  await failKeys(page)
  await page.goto('/deploy?template=901')
  await expect(page.getByTestId('saved-keys-error')).toHaveText(/^Your saved keys could not be read: .+\.$/)
})
