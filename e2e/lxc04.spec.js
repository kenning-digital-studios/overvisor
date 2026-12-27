// SPDX-License-Identifier: AGPL-3.0-or-later
// LXC-01 phase 4: New container (the wizard, what it sends, the sign-in rule, the password), the templates to download, and a container that
// becomes a template. Against the mock's answers by the contract (e2e/mock-lxc04.mjs).
import AxeBuilder from '@axe-core/playwright'
import { expect, expectReason, menuItem, panel, setTheme, test } from './helpers'

const LIVE = `http://127.0.0.1:${(Number(process.env.PW_PORT) || 4173) + 1}`
test.use({ baseURL: LIVE, viewport: { width: 1440, height: 1000 }, reducedMotion: 'reduce' })
const signIn = (page, role = 'admin', ms = 300) => page.request.get(`/__mock/session?role=${role}&task_ms=${ms}`)
test.beforeEach(({ page }) => signIn(page))

const API = '/api/v1/clusters/acme-lab'
const DEBIAN = 'local:vztmpl/debian-13-standard_13.1-1_amd64.tar.zst'
const ALPINE = 'alpine-3.24-default_20260612_amd64.tar.xz'
// Made up for the test: a syntactically valid ed25519 public key with no private half.
const KEY = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${'A'.repeat(43)} test@example.invalid`
const SECRET = 'canary-Pa55-word'
const mock = (page, q) => page.request.get(`/__mock/ct?${q}`)
const writes = async (page) => (await page.request.get('/__mock/writes')).json()
const creates = async (page) => (await writes(page)).filter((w) => w.path === '/cts')
const post = async (page, path, data) => { const r = await page.request.post(`${API}${path}`, { data, headers: { 'X-Overvisor-Intent': '1' } }); return { status: r.status(), body: await r.json() } }
const T = (page, id) => page.getByTestId(id)
const answer = (status, body) => (r) => r.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) })
const alpine = (page) => page.locator(`[data-testid=appliance][data-template="${ALPINE}"]`)
const status = (page) => alpine(page).getByTestId('appliance-status')
const row = (page, k) => T(page, 'ct-review').locator(`[data-row="${k}"]`)
const pick = (page, volid = DEBIAN) => page.locator(`[data-testid=ct-template][data-volid="${volid}"] input`).check()
/** The form with what it needs, but no sign-in. */
async function open(page, host = 'board1') {
  await page.goto('/new/container')
  await pick(page)
  await T(page, 'ct-hostname').fill(host)
}
const ready = (page) => expect(T(page, 'create-submit')).not.toHaveAttribute('aria-disabled', 'true')
const held = (page) => expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
/** The form complete: it can be sent. */
const openWithKey = async (page) => { await open(page); await T(page, 'ssh-paste').fill(KEY) }
/** Everything that this page keeps or shows: its address, its storages, its document (attributes too) and the state of its fields. */
const everywhere = (page) => page.evaluate(() => JSON.stringify([location.href, history.state, { ...localStorage }, { ...sessionStorage }, document.documentElement.outerHTML, document.title, document.cookie, [...document.querySelectorAll('input, textarea')].map((e) => e.value)]))

test('New container: from the menu to its page, with a key', async ({ page }) => {
  await page.goto('/guests')
  await T(page, 'new-menu').click()
  await expect(T(page, 'new-container')).toHaveAccessibleName('New container')
  await T(page, 'new-container').click()
  await expect(page).toHaveURL(/\/new\/container$/)
  for (const s of ['template', 'general', 'disk', 'size', 'network', 'signin', 'options', 'review']) await expect(T(page, `section-${s}`)).toBeVisible()
  await expect(page.getByTestId('ct-template')).toHaveCount(2)
  await pick(page)
  await T(page, 'ct-hostname').fill('board1')
  await T(page, 'ct-storage').selectOption('san-vm')
  await T(page, 'ct-cores').fill('2')
  await T(page, 'ct-memory').fill('1024')
  await T(page, 'hw-ip4-mode').selectOption('static')
  await T(page, 'hw-ip4').fill('10.20.0.90/24')
  await T(page, 'hw-gw4').fill('10.20.0.1')
  await T(page, 'hw-nameserver').fill('10.20.0.60')
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ct-onboot').check()
  await T(page, 'ct-start').check()
  await T(page, 'ct-tags').fill('prod web')
  await expect(row(page, 'Size')).toHaveText('2 cores, 1 GiB memory, 512 MiB swap')
  await expect(row(page, 'Network')).toHaveText('eth0 on vmbr0, 10.20.0.90/24, gateway 10.20.0.1, firewall on')
  await expect(row(page, 'Sign-in')).toHaveText('1 SSH key')
  await expect(row(page, 'Options')).toHaveText('unprivileged, nesting, starts at boot, tags prod web')
  await expect(row(page, 'Afterwards')).toHaveText('its configuration is checked, it is started')
  await expect(T(page, 'placement-why')).toContainText('has the most free memory')
  const params = T(page, 'create-params')
  await expect(params.locator('[data-param=unprivileged]')).toHaveText('true')
  await expect(params.locator('[data-param=rootfs]')).toHaveText('san-vm:8')
  await expect(T(page, 'plan-warnings')).toHaveCount(0)
  const vmid = await params.locator('[data-param=vmid]').textContent()

  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'ok', { timeout: 15_000 })
  await expect(T(page, 'job-chain')).toContainText(`CT ${vmid} on node`)
  await expect(T(page, 'job-step')).toHaveText([new RegExp(`^Create container ${vmid}Done`), /^Check its configurationDone/, /^StartDone/])
  await T(page, 'job-vm-link').click()
  await expect(T(page, 'ct-id')).toHaveText(`CT ${vmid}`)
  await expect(T(page, 'vm-header')).toContainText('Running')
  expect((await creates(page)).map((w) => w.body)).toEqual([{
    node: 'auto', hostname: 'board1', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 8 }, cores: 2, memory: 1024, swap: 512,
    net0: { name: 'eth0', bridge: 'vmbr0', ip: '10.20.0.90/24', gw: '10.20.0.1', firewall: true }, nameserver: ['10.20.0.60'], sshkeys: [KEY], nesting: true, onboot: true, start: true, tags: ['prod', 'web'],
  }])
})

test('HA: its own step, and HA starts it; the plan says when the storage is not shared', async ({ page }) => {
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ct-storage').selectOption('local-lvm')
  await T(page, 'ct-ha').check()
  await T(page, 'ct-start').check()
  await expect(T(page, 'plan-warnings')).toContainText('local-lvm is not shared')
  await T(page, 'ct-storage').selectOption('san-vm')
  await expect(T(page, 'plan-warnings')).toHaveCount(0)
  await expect(row(page, 'Afterwards')).toHaveText('its configuration is checked, it is added to HA, HA starts it')
  await ready(page)
  await T(page, 'create-submit').click()
  await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'ok', { timeout: 15_000 })
  await expect(T(page, 'job-step')).toHaveCount(4)
  await expect(T(page, 'job-step').nth(2)).toContainText('Add to HA')
  await expect(T(page, 'job-step').nth(3)).toContainText('Start (through HA)')
})

test('sign-in: with neither a key nor a password the form says so and sends nothing; each of them is enough', async ({ page }) => {
  await open(page)
  await expect(T(page, 'form-errors')).toHaveText(/Sign-in: nobody can sign in to this container: choose an SSH key, or set a password/)
  await expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'create-submit').click({ force: true })
  await expect(T(page, 'ssh-paste')).toBeFocused()
  await T(page, 'ct-hostname').press('Enter')
  expect(await creates(page)).toEqual([])

  await T(page, 'ct-password').fill('short')
  await expect(T(page, 'ct-password-error')).toHaveText('8 to 128 characters')
  await T(page, 'ct-password').fill(SECRET)
  await ready(page)
  await expect(row(page, 'Sign-in')).toHaveText('password set')
  await expect(T(page, 'plan-warnings')).toHaveCount(0) // the plan does not know of the password, and is not repeated
  await T(page, 'ct-password').fill('')
  await expect(T(page, 'form-errors')).toBeVisible()

  // a key saved here is ticked, and counts
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ssh-save').click()
  await expect(T(page, 'saved-key')).toBeChecked()
  await ready(page)
  await expect(row(page, 'Sign-in')).toHaveText('1 SSH key')
})

test('the password: type password, in the body of the create alone, and nowhere after a create', async ({ page }) => {
  const urls = []
  const bodies = []
  const logs = []
  page.on('request', (r) => { urls.push(r.url()); if (r.postData()) bodies.push([new URL(r.url()).pathname, r.postData()]) })
  page.on('console', (m) => logs.push(m.text()))
  await open(page)
  await expect(T(page, 'ct-password')).toHaveAttribute('type', 'password')
  await expect(T(page, 'ct-password')).toHaveAttribute('autocomplete', 'new-password')
  await expect(T(page, 'ct-password')).not.toHaveAttribute('name')
  await T(page, 'ct-password').fill(SECRET)
  await ready(page)
  // while it is typed: in the field, and nowhere else (not as an attribute of it either)
  expect((await everywhere(page)).split(SECRET)).toHaveLength(2)
  await expect(T(page, 'create-params').locator('[data-param=password]')).toHaveText('set')
  let left = null
  await page.route(`**${API}/cts`, async (r) => { const a = await r.fetch(); await new Promise((ok) => setTimeout(ok, 200)); await r.fulfill({ response: a }) })
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\/[0-9a-f]{16}$/)
  left = await everywhere(page)
  expect(left).not.toContain(SECRET)
  await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'ok', { timeout: 15_000 })
  expect(await everywhere(page)).not.toContain(SECRET)
  await page.goBack()
  await expect(T(page, 'ct-password')).toHaveValue('')
  expect(await everywhere(page)).not.toContain(SECRET)
  expect(bodies.filter(([, b]) => b.includes(SECRET)).map(([p]) => p)).toEqual([`${API}/cts`])
  expect(bodies.some(([p]) => p === `${API}/cts/plan`)).toBe(true)
  expect(urls.join('\n')).not.toContain(SECRET)
  expect(logs.join('\n')).not.toContain(SECRET)
})

test('the password is gone after every other answer too: a refusal, one that repeats it, no answer', async ({ page }) => {
  await open(page)
  const send = async () => { await T(page, 'ct-password').fill(SECRET); await ready(page); await T(page, 'create-submit').click() }
  const gone = async (said) => {
    await expect(T(page, 'create-error')).toContainText(said)
    await expect(T(page, 'create-error')).toContainText('type the password again')
    await expect(T(page, 'ct-password')).toHaveValue('')
    await expect(T(page, 'form-errors')).toContainText('nobody can sign in') // so it does not go out without one
    expect(await everywhere(page)).not.toContain(SECRET)
  }
  await mock(page, 'create=error')
  await send()
  await gone(/Proxmox refused to create the container \(container \d+ on node\d\): ostemplate/)
  await mock(page, 'create=echo')
  await send()
  await gone('Proxmox refused the value (password)')
  await page.route(`**${API}/cts`, (r) => r.abort())
  await send()
  await gone('Cannot reach overvisor-api')
  await page.unroute(`**${API}/cts`)
  await page.route(`**${API}/cts`, (r) => r.fulfill({ status: 504, contentType: 'text/html', body: '<h1>' }))
  await send()
  await gone('504')
})

test("refusals at the form, in the API's words; the page's own checks at their fields", async ({ page }) => {
  await open(page, 'ci1')
  await T(page, 'ssh-paste').fill(KEY)
  await expect(T(page, 'ct-hostname-error')).toHaveText('a guest named ci1 already exists')
  await T(page, 'ct-hostname').fill('board1')
  await T(page, 'ct-id').fill('312')
  await expect(T(page, 'ct-id-error')).toHaveText('312 is in use')
  await T(page, 'ct-id').fill('')
  // the root disk's storage is on node1 only
  await T(page, 'ct-storage').selectOption('scratch')
  await expect(T(page, 'placement-why')).toContainText('node1 is the only node')
  await T(page, 'ct-node').selectOption('node2')
  await expect(T(page, 'ct-storage-error')).toHaveText('scratch does not hold container volumes on node2')
  await T(page, 'ct-storage').selectOption('san-vm')
  await expect(T(page, 'placement-why')).toHaveText('node2, as chosen')
  // somebody else was quicker: the plan was fine, the create is refused
  await T(page, 'ct-id').fill('330')
  await expect(T(page, 'create-params').locator('[data-param=vmid]')).toHaveText('330')
  await ready(page)
  expect((await post(page, '/cts', { node: 'node2', vmid: 330, hostname: 'other1', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 1 }, cores: 1, memory: 64, swap: 0 })).status).toBe(202)
  await T(page, 'create-submit').click()
  await expect(T(page, 'create-error')).toHaveText('VM ID 330 is already in use')
  await expect(page).toHaveURL(/\/new\/container$/)
  // no node can take it: the plan says which lacks what
  await T(page, 'ct-id').fill('')
  await T(page, 'ct-memory').fill('16777216')
  await expect(T(page, 'plan-error')).toContainText('node2 cannot take it: only')
})

test('a container that is not managed, or was not made: the job says why, and goes no further', async ({ page }) => {
  for (const [how, step, why, link] of [['unmanaged', 'check', 'Overvisor does not manage the container that was made. It is privileged.', 1], ['fail', 'create', 'Its task log says why', 0]]) {
    await mock(page, `create=${how}`)
    await open(page, `board-${how}`)
    await T(page, 'ssh-paste').fill(KEY)
    await T(page, 'ct-start').check()
    await ready(page)
    await T(page, 'create-submit').click()
    await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'failed', { timeout: 15_000 })
    await expect(page.locator(`[data-testid=job-step][data-step=${step}]`)).toContainText(why)
    await expect(page.locator('[data-testid=job-step][data-step=start]')).toHaveAttribute('data-status', 'skipped')
    await expect(T(page, 'job-vm-link')).toHaveCount(link)
  }
  await T(page, 'task-tray').click()
  await expect(T(page, 'job-row').first()).toContainText('1 container')
})

test("Proxmox's list: columns, status, search; a download is followed and then used", async ({ page }) => {
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await expect(T(page, 'appliance-table').locator('thead th')).toHaveText(['Name', 'OS', 'Version', 'Section', 'Architecture', 'Status', 'Action'])
  await expect(T(page, 'appliance')).toHaveCount(9)
  const at = (name) => page.locator(`[data-testid=appliance][data-template="${name}"]`)
  const status = (name) => at(name).getByTestId('appliance-status')
  await expect(status('debian-13-standard_13.1-1_amd64.tar.zst')).toHaveText('Downloaded')
  await expect(status(ALPINE)).toHaveText('Not downloaded')
  await T(page, 'appliance-search').fill('alpine')
  await expect(T(page, 'appliance')).toHaveCount(1)
  await expect(at(ALPINE).locator('td')).toHaveText([/LXC default image for alpine 3\.24/, 'alpine', '20260612', 'system', 'amd64', 'Not downloaded', /^Download/])

  await T(page, 'appliance-search').fill('alpine nothing')
  await expect(T(page, 'appliance-table')).toContainText('Nothing matches “alpine nothing”.')
  await expect(T(page, 'appliance-table')).not.toContainText('Proxmox offers no template')
  await T(page, 'appliance-search').fill('alpine')
  await mock(page, 'download=fail')
  await at(ALPINE).getByTestId('appliance-download').click()
  await expect(status(ALPINE)).toContainText('Failed', { timeout: 10_000 })
  await expect(status(ALPINE)).toContainText('unexpected status')
  await signInSlow(page)
  await at(ALPINE).getByTestId('appliance-download').click()
  await expect(status(ALPINE)).toHaveText('Downloading')
  await expect(status(ALPINE)).toHaveText('Downloaded', { timeout: 15_000 })
  await at(ALPINE).getByTestId('appliance-use').click()
  await expect(page.locator(`[data-testid=ct-template][data-volid="local:vztmpl/${ALPINE}"] input`)).toBeChecked()
  expect((await writes(page)).at(-1)).toEqual({ method: 'POST', path: '/nodes/node1/storage/local/appliances', body: { template: ALPINE } })
})
/** The same session with slower tasks: "Downloading" is there to see. */
const signInSlow = (page) => page.request.get('/__mock/ct?task_ms=1500')

test("Proxmox's list: a refusal at its row, and a list that cannot be read", async ({ page }) => {
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await expect(T(page, 'appliance')).toHaveCount(9)
  expect((await post(page, '/nodes/node1/storage/local/appliances', { template: ALPINE })).status).toBe(202)
  await page.waitForTimeout(600)
  const alpine = page.locator(`[data-testid=appliance][data-template="${ALPINE}"]`)
  await page.route('**/content?content=vztmpl', (r) => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"no"}' }))
  await alpine.getByTestId('appliance-download').click()
  await expect(alpine.getByTestId('appliance-status')).toContainText(`${ALPINE} is already on local`)
  await page.route('**/nodes/node3/appliances', (r) => r.fulfill({ status: 502, contentType: 'application/json', body: '{"error":"pve","detail":"Proxmox did not answer"}' }))
  await T(page, 'appliance-node').selectOption('node3')
  await expect(T(page, 'appliance-error')).toContainText("Proxmox's list on node3 could not be read: Proxmox did not answer")
  await expect(T(page, 'appliance')).toHaveCount(0)
  await page.unroute('**/nodes/node3/appliances')
  await T(page, 'appliance-error').getByRole('button').click()
  await expect(T(page, 'appliance')).toHaveCount(9)
  await page.reload()
  await expect(T(page, 'ct-templates-unread')).toContainText('local on node1')
})

test('nothing that a container cannot have is offered, or taken by the API', async ({ page }) => {
  await open(page)
  const words = (await T(page, 'new-ct-form').innerText()).toLowerCase()
  for (const w of ['privileged container', 'keyctl', 'fuse', 'mknod', 'hook', 'device', 'quota', 'mount point', 'raw', 'iso', 'cloud-init']) expect(words, w).not.toMatch(new RegExp(`\\b${w}\\b`))
  const body = { node: 'auto', hostname: 'board2', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 1 }, cores: 1, memory: 64, swap: 0 }
  expect((await post(page, '/cts/plan', body)).status).toBe(200)
  for (const k of ['unprivileged', 'restore', 'force', 'unique', 'template', 'entrypoint', 'env', 'ostype', 'arch', 'cmode', 'lock', 'debug', 'bwlimit', 'hookscript', 'dev0', 'mp0', 'unused0', 'storage', 'ha-managed', 'features', 'console', 'tty', 'timezone', 'protection', 'startup', 'description', 'ssh-public-keys']) {
    for (const path of ['/cts/plan', '/cts']) expect(await post(page, path, { ...body, [k]: 1 }), k).toMatchObject({ status: 400, body: { error: 'bad_request', detail: [{ field: k, msg: 'Extra inputs are not permitted' }] } })
  }
  expect((await post(page, '/cts/plan', { ...body, rootfs: { ...body.rootfs, quota: true } })).status).toBe(400)
})

test('a viewer looks and cannot create or download', async ({ page }) => {
  await signIn(page, 'viewer')
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await expect(T(page, 'gate-reason')).toContainText('Needs overvisor-admins')
  await expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'ct-templates-download').click()
  await expect(T(page, 'appliance-download').first()).toHaveAttribute('aria-disabled', 'true')
  await expect(T(page, 'appliance-download').first()).toHaveAccessibleDescription(/Needs overvisor-admins/)
  expect(await writes(page)).toEqual([])
})

test('the palette opens it', async ({ page }) => {
  await page.goto('/guests')
  await expect(T(page, 'new-menu')).toBeVisible()
  await page.keyboard.press('Control+k')
  await page.getByRole('combobox', { name: /type an action/ }).fill('new container')
  await page.locator('#opt-new-container').click()
  await expect(page).toHaveURL(/\/new\/container$/)
})

test('Convert to template: the name typed and the digest; the task list is followed and the page reads it again', async ({ page }) => {
  await page.goto('/guests/313')
  await (await menuItem(page, 'more', 'ct-convert')).click()
  await expect(panel(page)).toContainText('CT 313 (wiki1) on node1 becomes a template.')
  await expect(panel(page)).toContainText('There is no way back')
  const go = T(page, 'confirm-submit')
  for (const t of ['', 'wiki', 'WIKI1']) { await T(page, 'confirm-input').fill(t); await go.click({ force: true }) }
  expect(await writes(page)).toEqual([])
  await T(page, 'confirm-input').fill('wiki1')
  await go.click()
  await expect(panel(page)).toBeHidden()
  await expect(T(page, 'toast').filter({ hasText: 'Convert wiki1 to a template: OK' })).toBeVisible({ timeout: 15_000 })
  await expect(T(page, 'action-clone')).toBeVisible({ timeout: 10_000 }) // a template's own bar
  await expect(T(page, 'action-console')).toHaveCount(0)
  await T(page, 'menu-more').click()
  await expect(T(page, 'ct-convert')).toHaveCount(0)
  expect(await writes(page)).toEqual([{ method: 'POST', path: '/cts/node1/313/template', body: { confirm: 'wiki1', digest: expect.stringMatching(/^[0-9a-f]{40}$/) } }])
  await page.goto('/guests/313?panel=convert')
  await expect(T(page, 'panel-unavailable')).toHaveText('Unavailable: Already a template.')
})

test('Convert to template: when it is not possible, and why', async ({ page }) => {
  await page.goto('/guests/312')
  await expectReason(page, await menuItem(page, 'more', 'ct-convert'), 'Shut it down first')
  await page.goto('/guests/315')
  await expectReason(page, await menuItem(page, 'more', 'ct-convert'), 'Overvisor does not manage this container')
  await page.goto('/guests/314') // a template
  await T(page, 'menu-more').click()
  await expect(T(page, 'vm-delete')).toBeVisible()
  await expect(T(page, 'ct-convert')).toHaveCount(0)
  await page.keyboard.press('Escape')
  await page.goto('/guests/313?panel=snapshot')
  await panel(page).getByRole('textbox').first().fill('before')
  await T(page, 'inline-confirm-submit').click()
  await expect(T(page, 'toast').filter({ hasText: ': OK' })).toBeVisible({ timeout: 10_000 })
  await page.goto('/guests/313')
  await expectReason(page, await menuItem(page, 'more', 'ct-convert'), 'Delete its snapshots first')
  await signIn(page, 'viewer')
  await page.goto('/guests/313')
  await expectReason(page, await menuItem(page, 'more', 'ct-convert'), 'Needs overvisor-admins')
})

test('Convert to template: a config that changed meanwhile is said, and asked again; other refusals in the form', async ({ page }) => {
  await page.goto('/guests/313?panel=convert')
  await T(page, 'confirm-input').fill('wiki1')
  await mock(page, 'vmid=313&set=cores:3')
  await T(page, 'confirm-submit').click()
  await expect(T(page, 'ct-changed')).toContainText('cores')
  await expect(T(page, 'confirm-input')).toHaveValue('') // a new form, for the config that is there now
  await mock(page, 'vmid=313&start=1')
  await T(page, 'confirm-input').fill('wiki1')
  await T(page, 'confirm-submit').click()
  await expect(T(page, 'confirm-error')).toHaveText('Container 313 is running: shut it down first')
  expect((await writes(page)).map((w) => w.path)).toEqual(['/cts/node1/313/template', '/cts/node1/313/template'])
})

// ---- from the review of the UI half: its proving tests (F1 to F10) and its guards ----

test('F1: a download that runs is still "Downloading" after a look at the other tab, and is not offered again', async ({ page }) => {
  await page.request.get('/__mock/ct?task_ms=6000')
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await alpine(page).getByTestId('appliance-download').click()
  await expect(alpine(page).getByTestId('appliance-status')).toHaveText('Downloading')
  await T(page, 'ct-templates-here').click()
  await T(page, 'ct-templates-download').click()
  await expect(alpine(page)).toBeVisible()
  expect(await alpine(page).getByTestId('appliance-status').innerText()).toBe('Downloading')
  await expect(alpine(page).getByTestId('appliance-download')).toHaveCount(0)
})

test('F1: also with another node and storage chosen, and a failed one keeps its reason', async ({ page }) => {
  await mock(page, 'download=fail')
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await T(page, 'appliance-node').selectOption('node3')
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toContainText('unexpected status', { timeout: 10_000 })
  await T(page, 'ct-templates-here').click()
  await T(page, 'ct-templates-download').click()
  await expect(T(page, 'appliance-node')).toHaveValue('node3')
  await expect(status(page)).toContainText('unexpected status')
  await expect(alpine(page).getByTestId('appliance-download')).toBeVisible() // it can be tried again
  // the chosen node is in the address, and nothing else was asked
  expect((await writes(page)).map((w) => w.path)).toEqual(['/nodes/node3/storage/local/appliances'])
})

test("F2: a short download ends as Downloaded with the API's 15 s cache of a storage's content, too", async ({ page }) => {
  test.setTimeout(60_000)
  await mock(page, 'cache=1') // as api/app/content.py: the POST of a download drops what was read, its end does not
  const reads = []
  page.on('request', (r) => { if (/node1\/storage\/local\/content\?content=vztmpl/.test(r.url())) reads.push(Date.now()) })
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await alpine(page).getByTestId('appliance-download').click()
  await expect(alpine(page).getByTestId('appliance-status')).toHaveText('Downloaded, reading it', { timeout: 10_000 })
  await expect(alpine(page).getByTestId('appliance-status')).toHaveText('Downloaded', { timeout: 20_000 })
  // with a pause between the reads, and none once the file is listed
  expect(reads.slice(1).filter((t, i) => t - reads[i] < 1000).length).toBeLessThanOrEqual(2) // the start and the end of the task read at once, too
  expect(reads.length).toBeLessThan(12)
  const n = reads.length
  await page.waitForTimeout(7000)
  expect(reads.length).toBe(n)
})

test('F2: a file that is deleted after its download is "Not downloaded" again, and is not waited for', async ({ page }) => {
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText('Downloaded', { timeout: 10_000 })
  const gone = await page.request.delete(`${API}/nodes/node1/storage/local/content`, { data: { volume: `local:vztmpl/${ALPINE}`, confirm: ALPINE }, headers: { 'X-Overvisor-Intent': '1' } })
  expect(gone.status()).toBe(202)
  await page.waitForTimeout(500)
  await page.locator('[data-testid=appliance][data-template^="rockylinux"]').getByTestId('appliance-download').click() // its end reads the storages
  await expect(status(page)).toHaveText('Not downloaded', { timeout: 10_000 })
  await expect(alpine(page).getByTestId('appliance-download')).toBeVisible()
})

test('a template that only some nodes have: the status of the others, and the node the plan takes', async ({ page }) => {
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await T(page, 'appliance-node').selectOption('node2')
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText('Downloaded', { timeout: 10_000 })
  await T(page, 'appliance-node').selectOption('node3')
  await expect(status(page)).toHaveText('On local of node2')
  await expect(alpine(page).getByTestId('appliance-download')).toBeVisible()
  await T(page, 'appliance-node').selectOption('node2')
  await alpine(page).getByTestId('appliance-use').click()
  await expect(page.locator(`[data-testid=ct-template][data-volid="local:vztmpl/${ALPINE}"] td`).nth(2)).toHaveText('node2')
  await T(page, 'ct-hostname').fill('board1')
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ct-storage').selectOption('san-vm')
  await expect(T(page, 'placement-why')).toContainText('node2 is the only node it can go to: the template is on local of node2 only')
  await T(page, 'ct-node').selectOption('node3')
  await expect(T(page, 'form-errors')).toContainText('local of node3 does not have it')
})

test('a download that ended with warnings has downloaded the file', async ({ page }) => {
  await mock(page, 'download=warn')
  const seen = []
  await page.exposeFunction('sawStatus', (t) => { seen.push(t) })
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await expect(alpine(page)).toBeVisible()
  await status(page).evaluate((e) => new MutationObserver(() => window.sawStatus(e.innerText)).observe(e, { childList: true, subtree: true, characterData: true }))
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText('Downloaded', { timeout: 10_000 })
  await expect(T(page, 'toast').filter({ hasText: `Download ${ALPINE}` })).toContainText('WARNINGS: 1')
  expect(seen.join()).not.toContain('Failed')
})

test('F3: more than 256 bytes are said at the field and not sent; the API refuses them in the same words', async ({ page }) => {
  await open(page)
  await expect(T(page, 'section-signin')).toContainText('8 to 128 characters, at most 256 bytes')
  await T(page, 'ct-password').fill('😀'.repeat(65))
  await expect(T(page, 'ct-password-error')).toHaveText('at most 256 bytes: an accented letter takes 2 of them, an emoji 4')
  await expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
  await T(page, 'ct-password').fill('é'.repeat(128))
  await ready(page)
  const body = { node: 'auto', hostname: 'board3', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 1 }, cores: 1, memory: 64, swap: 0 }
  const over = [{ field: 'password', msg: 'Value error, at most 256 bytes: an accented letter takes 2 of them, an emoji 4' }]
  for (const path of ['/cts/plan', '/cts']) expect(await post(page, path, { ...body, password: '😀'.repeat(65) })).toEqual({ status: 400, body: { error: 'bad_request', detail: over } })
  expect((await post(page, '/cts/plan', { ...body, password: '😀'.repeat(64) })).status).toBe(200)
})

test('F5: with a key too, an emptied password does not turn into a container without one at the next click', async ({ page }) => {
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ct-password').fill(SECRET)
  await ready(page)
  await page.request.get('/__mock/ct?create=error')
  await T(page, 'create-submit').click()
  await expect(T(page, 'create-error')).toContainText('type the password again')
  await T(page, 'create-submit').click({ force: true }) // also when the button waits for the password
  await page.waitForTimeout(1500)
  const bodies = (await writes(page)).filter((w) => w.path === '/cts').map((w) => 'password' in w.body)
  expect(bodies).toEqual([true]) // now: [true, false], and the second one is made
})

test('F5: the button waits until the field was touched: typed again it goes out, or emptied by hand the key alone does', async ({ page }) => {
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  const refused = async () => {
    await T(page, 'ct-password').fill(SECRET)
    await ready(page)
    await mock(page, 'create=error')
    await T(page, 'create-submit').click()
    await expect(T(page, 'form-errors')).toContainText('Password: type it again')
    await expect(T(page, 'ct-password-error')).toHaveText('type it again')
    await expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
    for (let i = 0; i < 2; i++) await T(page, 'create-submit').click({ force: true }) // the field gets the focus, which is not a touch
    await expect(T(page, 'ct-password')).toBeFocused()
    await expect(T(page, 'create-submit')).toHaveAttribute('aria-disabled', 'true')
  }
  await refused()
  await T(page, 'ct-password').fill(SECRET)
  await ready(page)
  await expect(T(page, 'create-error')).not.toContainText('type the password again')
  await refused()
  await T(page, 'ct-password').pressSequentially('x')
  await page.keyboard.press('Backspace')
  await ready(page)
  await expect(row(page, 'Sign-in')).toHaveText('1 SSH key')
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  expect((await creates(page)).map((w) => 'password' in w.body)).toEqual([true, true, false])
})

test('F6: storages that could not be read are not called empty', async ({ page }) => {
  await page.route('**/content?content=vztmpl', answer(502, { error: 'pve', detail: 'no' }))
  await page.goto('/new/container')
  await expect(T(page, 'ct-templates-unread')).toContainText('local on node1', { timeout: 15_000 })
  await expect(T(page, 'ct-templates-none')).toHaveCount(0)
})

test('F9: no answer to the create: the form says that the container may have been made', async ({ page }) => {
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await ready(page)
  await page.route(`**${API}/cts`, async (r) => { await r.fetch(); await r.abort() }) // made, and the answer lost
  await T(page, 'create-submit').click()
  await expect(T(page, 'create-error')).toBeVisible()
  await expect.poll(async () => (await (await page.request.get(`${API}/cluster/resources`)).json()).data?.some((g) => g.name === 'board1')).toBe(true)
  await expect(T(page, 'create-error')).toContainText(/may have been made/) // now: "Cannot reach overvisor-api"
})

test('F9: also for a 502 or a 504 of something else and an answer that was cut off; the sentence of the API stands alone', async ({ page }) => {
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  const maybe = 'The container may have been made: look at the guests first.'
  for (const [how, said] of [
    [(r) => r.fulfill({ status: 502, contentType: 'text/html', body: '<h1>' }), `The API answered 502. ${maybe}`],
    [(r) => r.fulfill({ status: 504, contentType: 'text/html', body: '<h1>' }), `The API answered 504. ${maybe}`],
    [(r) => r.fulfill({ status: 202, contentType: 'application/json', body: '{"upid":"UP' }), `The answer could not be read. ${maybe}`],
    [answer(502, { error: 'pve_refused', detail: 'Proxmox refused to create the container (container 330 on node2)' }), 'Proxmox refused to create the container (container 330 on node2)'],
    [answer(503, { error: 'cluster_unreachable' }), 'Writes not configured or the cluster is unreachable'],
  ]) {
    await page.route(`**${API}/cts`, how)
    await ready(page)
    await T(page, 'create-submit').click()
    await expect(T(page, 'create-error')).toHaveText(said)
    await page.unroute(`**${API}/cts`)
  }
  await mock(page, 'create=uncertain')
  await ready(page)
  await T(page, 'create-submit').click()
  await expect(T(page, 'create-error')).toHaveText(/^The request reached Proxmox but no answer came back\. .* It was the create of container \d+ on node\d, which may be there now: Overvisor has not checked it\.$/)
  expect((await (await page.request.get(`${API}/cluster/resources`)).json()).data.some((g) => g.name === 'board1')).toBe(true)
})

test('F10: the mock refuses the bodies that the API refuses (its CtCreateBody, each tried there)', async ({ page }) => {
  const body = { node: 'auto', hostname: 'board3', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 1 }, cores: 1, memory: 64, swap: 0 }
  const net0 = { name: 'eth0', bridge: 'vmbr0', ip: 'dhcp' }
  const taken = []
  for (const [what, more] of Object.entries({
    'one key twice': { sshkeys: [KEY, `${KEY} laptop`] }, 'one tag twice': { tags: ['a', 'A'] }, 'no such tier': { tags: ['tier-9'] }, 'two tiers': { tags: ['tier-0', 'tier-1'] }, 'keys null': { sshkeys: null },
    'nesting null': { nesting: null }, 'a gateway without an address': { net0: { ...net0, gw: '10.20.0.1' } }, 'a gateway of the other family': { net0: { ...net0, ip: '10.20.0.9/24', gw: '::1' } }, 'a multicast MAC address': { net0: { ...net0, hwaddr: '01:00:00:00:00:00' } },
  })) {
    const r = await page.request.post(`${API}/cts/plan`, { data: { ...body, ...more }, headers: { 'X-Overvisor-Intent': '1' } })
    if (r.status() !== 400) taken.push(what)
  }
  expect(taken).toEqual([])
})

test("F10: the mock names the API's inner fields, with its words", async ({ page }) => {
  const body = { node: 'auto', hostname: 'board3', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 0 }, cores: 1, memory: 64, swap: 0, sshkeys: [KEY, KEY], net0: { name: 'eth0', bridge: 'vmbr0', tag: 4095 } }
  expect((await post(page, '/cts/plan', body)).body).toEqual({ error: 'bad_request', detail: [
    { field: 'rootfs.size_gb', msg: 'Input should be greater than or equal to 1' }, { field: 'net0.tag', msg: 'Input should be less than or equal to 4094' }, { field: 'sshkeys', msg: 'Value error, the same key is listed twice' }] })
})

test('guard: the password after a 400 of another field, a 401, a sign-in redirect, a 504 with a sentence, and Back and Forward', async ({ page }) => {
  const logs = []
  page.on('console', (m) => logs.push(m.text()))
  page.on('pageerror', (e) => logs.push(String(e)))
  await open(page)
  const cases = [
    [answer(400, { error: 'bad_request', detail: [{ field: 'net0.tag', msg: 'Input should be less than or equal to 4094' }] }), 'net0.tag: Input should be less than or equal to 4094'],
    [answer(400, { error: 'bad_request', detail: [{ field: '', msg: 'Value error, password: no control characters, line breaks or special spaces' }] }), 'password: no control characters'],
    [answer(401, { error: 'unauthorized' }), 'sign in again'],
    [(r) => r.fulfill({ status: 302, headers: { location: '/sign-in' } }), 'sign in again'],
    [answer(504, { error: 'write_uncertain', detail: 'Proxmox did not answer in time. Container 331 may have been made on node2.' }), 'Container 331 may have been made on node2.'],
    [answer(409, { error: 'name_taken', detail: 'A guest named board1 already exists' }), 'A guest named board1 already exists'],
    [answer(400, { error: 'no_node', detail: 'No node has local and san-vm: node1: offline' }), 'No node has local and san-vm: node1: offline'],
  ]
  for (const [how, said] of cases) {
    await page.route(`**${API}/cts`, how)
    await T(page, 'ct-password').fill(SECRET)
    await ready(page)
    await T(page, 'create-submit').click()
    await expect(T(page, 'create-error')).toContainText(said)
    await expect(T(page, 'create-error')).not.toContainText('Value error')
    await expect(T(page, 'ct-password')).toHaveValue('')
    expect(await everywhere(page), said).not.toContain(SECRET)
    await page.unroute(`**${API}/cts`)
  }
  // typed, not sent, then away and back
  await T(page, 'ct-password').fill(SECRET)
  await page.getByRole('link', { name: 'Cancel' }).click()
  await expect(T(page, 'new-ct-form')).toHaveCount(0) // the address changes a moment before the page does
  expect(await everywhere(page)).not.toContain(SECRET)
  await page.goBack()
  await expect(T(page, 'ct-password')).toHaveValue('')
  await page.goForward()
  await page.goBack()
  await expect(T(page, 'ct-password')).toHaveValue('')
  expect(await everywhere(page)).not.toContain(SECRET)
  expect(logs.join('\n')).not.toContain(SECRET)
})

test('guard: the body with the most: exactly what the form shows', async ({ page }) => {
  await open(page, 'Board-2')
  await T(page, 'ct-node').selectOption('node2')
  await T(page, 'ct-id').fill('345')
  await T(page, 'ct-storage').selectOption('san-vm')
  await T(page, 'ct-size').fill('20')
  await T(page, 'ct-swap').fill('0')
  await T(page, 'hw-ip4-mode').selectOption('static')
  await T(page, 'hw-ip4').fill('10.20.0.90/24')
  await T(page, 'hw-gw4').fill('10.20.0.1')
  await T(page, 'hw-ip6-mode').selectOption('auto')
  await T(page, 'hw-net-tag').fill('30')
  await T(page, 'hw-nameserver').fill('10.20.0.60, 10.20.0.61')
  await T(page, 'hw-searchdomain').fill('acme.example')
  await T(page, 'ssh-paste').fill(`${KEY} alex and sam\n# a note\n${KEY.replace(/A{43}/, 'B'.repeat(43))}`)
  await T(page, 'ct-password').fill(SECRET)
  await T(page, 'ct-tags').fill('Prod, web')
  for (const c of ['ct-onboot', 'ct-start', 'ct-ha']) await T(page, c).check()
  await T(page, 'ct-nesting').uncheck()
  await ready(page)
  await expect(T(page, 'ct-review')).toContainText('2 SSH keys, password set')
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  expect((await writes(page)).find((w) => w.path === '/cts').body).toEqual({
    node: 'node2', vmid: 345, hostname: 'Board-2', ostemplate: DEBIAN, rootfs: { storage: 'san-vm', size_gb: 20 }, cores: 1, memory: 512, swap: 0,
    net0: { name: 'eth0', bridge: 'vmbr0', ip: '10.20.0.90/24', gw: '10.20.0.1', ip6: 'auto', tag: 30, firewall: true }, nameserver: ['10.20.0.60', '10.20.0.61'], searchdomain: ['acme.example'],
    sshkeys: [`${KEY} alex and sam`, KEY.replace(/A{43}/, 'B'.repeat(43))], tags: ['prod', 'web'], onboot: true, start: true, ha: true, password: SECRET,
  })
})

test('guard: HA or the start is refused: the job page says why, skips the rest and links the container', async ({ page }) => {
  const step = (key, label, status, detail = null) => ({ key, label, status, detail, upid: null, node: 'node1', started: 1, ended: 2 })
  const why = 'HA moves db1 (VM 205) along when it starts container 331. Do it on its page, where that can be accepted'
  const job = (steps) => ({ data: { id: '0123456789abcdef', kind: 'create-container', title: 'Create container board1', user: 'admin@acme.example', node: 'node1', created: Date.now() / 1000, ended: Date.now() / 1000, status: 'failed', source: {}, chains: [{ vmid: 331, name: 'board1', node: 'node1', status: 'failed', steps }] } })
  for (const steps of [
    [step('create', 'Create container 331', 'ok'), step('check', 'Check its configuration', 'ok'), step('ha', 'Add to HA', 'failed', why), step('start', 'Start (through HA)', 'skipped')],
    [step('create', 'Create container 331', 'warnings', 'WARNINGS: 1. Its task log says why'), step('check', 'Check its configuration', 'ok'), step('start', 'Start', 'failed', why)],
  ]) {
    await page.route(`**${API}/jobs/0123456789abcdef`, answer(200, job(steps)))
    await page.goto('/jobs/0123456789abcdef')
    await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'failed')
    await expect(page.locator('[data-testid=job-step][data-status=failed]')).toContainText(why)
    await expect(T(page, 'job-vm-link')).toHaveAttribute('href', /\/guests\/331$/)
    await page.unroute(`**${API}/jobs/0123456789abcdef`)
  }
})

test('guard: Enter sends nothing, in any field of the form, also when it could be sent', async ({ page }) => {
  await open(page)
  await T(page, 'ct-password').fill(SECRET)
  await ready(page)
  for (const id of ['ct-hostname', 'ct-id', 'ct-password', 'ct-tags']) await T(page, id).press('Enter')
  await page.waitForTimeout(500)
  expect((await writes(page)).filter((w) => w.path === '/cts')).toEqual([])
})

test('a refused HA step, a refused start: the job stops there, and the container is linked', async ({ page }) => {
  for (const [how, failed, after] of [['ha', 'ha', 'start'], ['start', 'start', null]]) {
    await mock(page, `create=${how}`)
    await open(page, `board-${how}`)
    await T(page, 'ssh-paste').fill(KEY)
    await T(page, 'ct-storage').selectOption('san-vm')
    await T(page, 'ct-start').check()
    if (how === 'ha') await T(page, 'ct-ha').check()
    await ready(page)
    await T(page, 'create-submit').click()
    await expect(T(page, 'job-page')).toHaveAttribute('data-status', 'failed', { timeout: 15_000 })
    await expect(page.locator(`[data-testid=job-step][data-step=${failed}]`)).toContainText('HA moves db1 (VM 205) along')
    if (after) await expect(page.locator(`[data-testid=job-step][data-step=${after}]`)).toHaveAttribute('data-status', 'skipped')
    await expect(T(page, 'job-vm-link')).toBeVisible()
  }
})

// ---- the breaks that no test noticed (the review's table) ----

test('the password goes out as it was typed, with the space at each end', async ({ page }) => {
  await open(page)
  await T(page, 'ct-password').fill(` ${SECRET} `)
  await ready(page)
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  expect((await creates(page)).map((w) => w.body.password)).toEqual([` ${SECRET} `])
})

test('a submit event on a form that is not complete sends nothing', async ({ page }) => {
  const sent = []
  page.on('request', (r) => { if (r.method() === 'POST' && r.url().endsWith(`${API}/cts`)) sent.push(r.postData()) })
  await page.goto('/new/container')
  await expect(T(page, 'form-errors')).toBeVisible()
  await T(page, 'new-ct-form').evaluate((f) => f.requestSubmit())
  await page.waitForTimeout(500)
  expect(sent).toEqual([])
  await expect(T(page, 'create-error')).toHaveCount(0)
  await expect(page).toHaveURL(/\/new\/container$/)
})

test('the chosen pool is in the body, and in the review', async ({ page }) => {
  await mock(page, 'pool=web')
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await T(page, 'ct-pool').selectOption('web')
  await ready(page)
  await expect(row(page, 'Options')).toContainText('pool web')
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  expect((await creates(page)).map((w) => w.body.pool)).toEqual(['web'])
})

test('nesting says what it does, at its field', async ({ page }) => {
  await open(page)
  await expect(page.locator('label', { has: T(page, 'ct-nesting') })).toHaveText("NestingThe container sees the host's /proc and /sys. Needed by systemd services that isolate themselves, and by containers inside the container.")
})

test('the tray calls it a container from the start, before the job was read', async ({ page }) => {
  await page.route(`**${API}/jobs**`, (r) => r.abort())
  await page.route(`**${API}/jobs/**`, (r) => r.abort())
  await open(page)
  await T(page, 'ssh-paste').fill(KEY)
  await ready(page)
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  await T(page, 'task-tray').click()
  await expect(T(page, 'job-row')).toContainText('Create container board1')
  await expect(T(page, 'job-row')).toContainText('1 container')
})

test('F4: Convert to template with a task list that cannot be read: it is sent, and its result is said to be unknown', async ({ page }) => {
  await page.route(`**${API}/tasks**`, answer(502, { error: 'pve', detail: 'no' }))
  await page.goto('/guests/313?panel=convert')
  await T(page, 'confirm-input').fill('wiki1')
  await T(page, 'confirm-submit').click()
  await expect(T(page, 'toast')).toContainText('Started: Convert wiki1 to a template')
  await expect(T(page, 'toast')).toContainText('Its result is not known: the task list could not be read. Look at the container.')
  await expect(T(page, 'toast')).not.toContainText('Follow it in Tasks')
  await page.unroute(`**${API}/tasks**`)
  await page.waitForTimeout(3000)
  await expect(T(page, 'toast').filter({ hasText: ': OK' })).toHaveCount(0)
  expect((await writes(page)).map((w) => w.path)).toEqual(['/cts/node1/313/template'])
})

/** The download table, and a click on Download at the alpine template. */
const download = async (page) => { await page.goto('/new/container'); await T(page, 'ct-templates-download').click(); await alpine(page).getByTestId('appliance-download').click() }
const BUSY = `${ALPINE} is being downloaded on node1 now: wait for that task to end`
/** No answer about the storages has the downloaded file: somebody deleted it at once, or the storage does not show it. */
const neverListed = (page) => page.route('**/content?content=vztmpl', async (r) => { const a = await (await r.fetch()).json(); await r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ...a, data: a.data.filter((x) => !x.volid.endsWith(ALPINE)) }) }) })

test('S1: a file that never shows in the list: the row does not say "reading it" for ever', async ({ page }) => {
  test.setTimeout(60_000)
  await page.clock.install()
  await neverListed(page)
  await download(page)
  await expect(async () => { await page.clock.runFor(1000); await expect(status(page)).toHaveText('Downloaded, reading it', { timeout: 200 }) }).toPass({ timeout: 15_000 })
  for (let i = 0; i < 24; i++) { await page.clock.runFor(5000); await page.waitForTimeout(100) } // two minutes
  await expect(status(page)).not.toHaveText('Downloaded, reading it') // now: for as long as the page is open, with no button and no reason
})

test('S2: a download that somebody else runs is not "Failed" (409 busy)', async ({ page }) => {
  await page.route('**/storage/local/appliances', answer(409, { error: 'busy', detail: BUSY }))
  await download(page)
  await expect(status(page)).toContainText(BUSY)
  await expect(status(page)).not.toContainText('Failed') // now: a red "Failed", with "is being downloaded" under it
})

test('S3: a 502 of the API about a read before the create does not say that the container may have been made', async ({ page }) => {
  await openWithKey(page)
  await ready(page)
  // api/app/main.py, the handlers of PveHttpError and PveUnauthorized. After the create was sent, the API always has a sentence (lxccreate.py, send_create)
  for (const body of [{ error: 'pve_error', upstream_status: 500 }, { error: 'pve_unauthorized', upstream_status: 401 }]) {
    await page.route(`**${API}/cts`, answer(502, body))
    await ready(page)
    await T(page, 'create-submit').click()
    await expect(T(page, 'create-error')).toBeVisible()
    await expect.soft(T(page, 'create-error')).not.toContainText('may have been made')
    await page.unroute(`**${API}/cts`)
  }
})

test('S4: the mock refuses a second download of a file that is still being downloaded, as the API does', async ({ page }) => {
  await page.request.get('/__mock/ct?task_ms=5000')
  const send = async () => { const r = await page.request.post(`${API}/nodes/node1/storage/local/appliances`, { data: { template: ALPINE }, headers: { 'X-Overvisor-Intent': '1' } }); return [r.status(), (await r.json()).error] }
  expect((await send())[0]).toBe(202)
  expect(await send()).toEqual([409, 'busy'])
})

test('S2: 409 busy: when the other download has ended, the row is Downloaded without a reload', async ({ page }) => {
  await page.request.get('/__mock/ct?task_ms=3000')
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await page.request.post(`${API}/nodes/node1/storage/local/appliances`, { data: { template: ALPINE }, headers: { 'X-Overvisor-Intent': '1' } }) // another tab
  await page.route('**/storage/local/appliances', answer(409, { error: 'busy', detail: BUSY }))
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toContainText(BUSY)
  await expect(status(page)).toHaveText('Downloaded', { timeout: 20_000 }) // now: "Failed" until the page is loaded again, unless the task list happened to see that task run
})

test('guard: the storages are not read again in a hidden tab', async ({ page }) => {
  test.setTimeout(60_000)
  const reads = []
  await neverListed(page)
  page.on('request', (r) => { if (/node1\/storage\/local\/content\?content=vztmpl/.test(r.url())) reads.push(1) })
  const during = async (ms) => { const n = reads.length; await page.waitForTimeout(ms); return reads.length - n }
  await download(page)
  await expect(status(page)).toHaveText('Downloaded, reading it', { timeout: 10_000 })
  expect(await during(9500)).toBeGreaterThan(0)
  const hide = (v) => page.evaluate((x) => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => x }) }, v)
  await hide(true)
  expect(await during(9500)).toBe(0)
  await hide(false)
  expect(await during(9500)).toBeGreaterThan(0)
})

test('guard: a download to one node is not shown as running on another', async ({ page }) => {
  await page.request.get('/__mock/ct?task_ms=8000')
  await download(page)
  await expect(status(page)).toHaveText('Downloading')
  await T(page, 'appliance-node').selectOption('node3')
  await expect(status(page)).toHaveText('Not downloaded')
  await T(page, 'appliance-node').selectOption('node1')
  await expect(status(page)).toHaveText('Downloading')
})

test('guard: a download that failed is not waited for', async ({ page }) => {
  const reads = []
  page.on('request', (r) => { if (/node1\/storage\/local\/content\?content=vztmpl/.test(r.url())) reads.push(1) })
  await page.request.get('/__mock/ct?download=fail')
  await download(page)
  await expect(status(page)).toContainText('unexpected status', { timeout: 10_000 })
  await page.waitForTimeout(1000)
  const n = reads.length
  await page.waitForTimeout(9500)
  expect(reads.length).toBe(n)
})

test('guard: an emptied password: Enter and a click do not pass; a paste, a filled field and a new page do, each with what is in the field', async ({ page, context }) => {
  await openWithKey(page)
  const refused = async () => {
    await T(page, 'ct-password').fill(SECRET)
    await ready(page)
    await page.request.get('/__mock/ct?create=error')
    await T(page, 'create-submit').click()
    await expect(T(page, 'create-error')).toBeVisible()
    await expect(T(page, 'ct-password')).toHaveValue('')
    await held(page)
  }
  await refused()
  await T(page, 'create-submit').click({ force: true })
  await T(page, 'ct-password').press('Enter')
  await T(page, 'ct-hostname').press('Enter')
  await T(page, 'create-submit').focus()
  await page.keyboard.press('Enter')
  await T(page, 'ct-tags').fill('web') // another field is no answer to it
  await page.waitForTimeout(900)
  await held(page)
  expect(await creates(page)).toHaveLength(1)
  // a paste, with the host name's field to copy from
  await T(page, 'ct-hostname').fill('pasted-Pa55')
  await T(page, 'ct-hostname').selectText()
  await page.keyboard.press('ControlOrMeta+c')
  await T(page, 'ct-password').focus()
  await page.keyboard.press('ControlOrMeta+v')
  await expect(T(page, 'ct-password')).toHaveValue('pasted-Pa55')
  await T(page, 'ct-hostname').fill('board1')
  await ready(page)
  await page.request.get('/__mock/ct?create=error')
  await T(page, 'create-submit').click()
  await expect(T(page, 'create-error')).toBeVisible() // the button is held while it is sent, too
  await held(page)
  // a password manager: it sets the value and fires `input`
  await T(page, 'ct-password').evaluate((el, v) => { Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })) }, 'filled-Pa55')
  await ready(page)
  // a second tab knows nothing of the first
  const second = await context.newPage()
  await second.goto('/new/container')
  await expect(T(second, 'ct-password')).toHaveValue('')
  await expect(T(second, 'form-errors')).not.toContainText('type it again')
  await second.close()
  await T(page, 'create-submit').click()
  await expect(page).toHaveURL(/\/jobs\//)
  expect((await creates(page)).map((w) => w.body.password)).toEqual([SECRET, 'pasted-Pa55', 'filled-Pa55'])
})

test('the storages are not read again before the last answer is there', async ({ page }) => {
  test.setTimeout(60_000)
  let hold = false
  const asked = []
  const waiting = []
  await neverListed(page)
  await page.route('**/nodes/node1/storage/local/content?content=vztmpl', async (r) => { asked.push(1); if (hold) await new Promise((go) => waiting.push(go)); await r.fallback() })
  await download(page)
  await expect(status(page)).toHaveText('Downloaded, reading it', { timeout: 10_000 })
  await page.waitForTimeout(1000) // the reads at the end of the task are over
  hold = true
  await expect.poll(() => waiting.length, { timeout: 10_000 }).toBe(1)
  const n = asked.length
  await page.waitForTimeout(9500)
  expect(asked.length).toBe(n)
  hold = false
  waiting.forEach((go) => go())
  await expect.poll(() => asked.length, { timeout: 10_000 }).toBeGreaterThan(n)
})

test('S1: after a minute the row says that the storage does not list it, nothing is read any more, and Download is there again', async ({ page }) => {
  test.setTimeout(60_000)
  const reads = []
  page.on('request', (r) => { if (/node1\/storage\/local\/content\?content=vztmpl/.test(r.url())) reads.push(1) })
  await page.clock.install()
  await neverListed(page)
  await download(page)
  await expect(async () => { await page.clock.runFor(1000); await expect(status(page)).toHaveText('Downloaded, reading it', { timeout: 200 }) }).toPass({ timeout: 15_000 })
  const pass = async (steps) => { for (let i = 0; i < steps; i++) { await page.clock.runFor(5000); await page.waitForTimeout(100) } }
  await pass(8)
  await expect(status(page)).toHaveText('Downloaded, reading it') // 40 seconds are not a minute
  await pass(12)
  await expect(status(page)).toContainText('Downloaded, but the storage does not list it')
  const n = reads.length
  await pass(6)
  expect(reads.length).toBe(n)
  // the API still has the file: 409 exists. Now the storage lists it
  await page.unroute('**/content?content=vztmpl')
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText('Downloaded')
  await expect(alpine(page).getByTestId('appliance-use')).toBeVisible()
})

test('S2: 409 exists: the storages are read again, and the row is Downloaded with its Use button', async ({ page }) => {
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await expect(status(page)).toHaveText('Not downloaded')
  expect((await post(page, '/nodes/node1/storage/local/appliances', { template: ALPINE })).status).toBe(202) // another tab
  await page.waitForTimeout(600)
  const refused = page.waitForResponse((r) => r.url().endsWith('/storage/local/appliances') && r.request().method() === 'POST')
  await alpine(page).getByTestId('appliance-download').click()
  expect((await refused).status()).toBe(409)
  await expect(status(page)).toHaveText('Downloaded', { timeout: 3000 }) // at once, not with the next task list
  await alpine(page).getByTestId('appliance-use').click()
  await expect(page.locator(`[data-testid=ct-template][data-volid="local:vztmpl/${ALPINE}"] input`)).toBeChecked()
})

test('S2: 409 busy with a file that never comes: "Downloading" while the task list shows it running, then what the lists say', async ({ page }) => {
  test.setTimeout(60_000)
  await mock(page, 'task_ms=1000000')
  await page.clock.install()
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  const other = await post(page, '/nodes/node1/storage/local/appliances', { template: ALPINE })
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText(`Downloading${BUSY}`)
  await expect(alpine(page).getByTestId('appliance-download')).toHaveCount(0)
  const pass = async (steps) => { for (let i = 0; i < steps; i++) { await page.clock.runFor(5000); await page.waitForTimeout(100) } }
  await pass(20)
  await expect(status(page)).toHaveText(`Downloading${BUSY}`) // longer than a minute, and it runs
  expect((await page.request.delete(`${API}/tasks/node1/${encodeURIComponent(other.body.upid)}`, { headers: { 'X-Overvisor-Intent': '1' } })).ok()).toBe(true)
  await pass(20)
  await expect(status(page)).toHaveText('Not downloaded')
  await expect(alpine(page).getByTestId('appliance-download')).toBeVisible()
})

test('S2: after 409 busy the file was listed and then deleted: the row is "Not downloaded", not "Downloading" again', async ({ page }) => {
  await mock(page, 'task_ms=1500')
  await page.goto('/new/container')
  await T(page, 'ct-templates-download').click()
  await expect(status(page)).toHaveText('Not downloaded')
  await post(page, '/nodes/node1/storage/local/appliances', { template: ALPINE }) // another tab
  await alpine(page).getByTestId('appliance-download').click()
  await expect(status(page)).toHaveText(`Downloading${BUSY}`)
  await expect(status(page)).toHaveText('Downloaded', { timeout: 15_000 })
  await mock(page, 'task_ms=300')
  const gone = await page.request.delete(`${API}/nodes/node1/storage/local/content`, { data: { volume: `local:vztmpl/${ALPINE}`, confirm: ALPINE }, headers: { 'X-Overvisor-Intent': '1' } })
  expect(gone.status()).toBe(202)
  await page.waitForTimeout(500)
  await page.locator('[data-testid=appliance][data-template^="rockylinux"]').getByTestId('appliance-download').click() // its end reads the storages
  await expect(status(page)).toHaveText('Not downloaded', { timeout: 10_000 })
  await expect(alpine(page).getByTestId('appliance-download')).toBeVisible()
})

test('S1: the minute is one in which the page was looked at: a hidden tab gets a new one', async ({ page }) => {
  test.setTimeout(60_000)
  await page.clock.install()
  await neverListed(page)
  await download(page)
  await expect(async () => { await page.clock.runFor(1000); await expect(status(page)).toHaveText('Downloaded, reading it', { timeout: 200 }) }).toPass({ timeout: 15_000 })
  const pass = async (steps) => { for (let i = 0; i < steps; i++) { await page.clock.runFor(5000); await page.waitForTimeout(100) } }
  const hide = (v) => page.evaluate((x) => { Object.defineProperty(document, 'hidden', { configurable: true, get: () => x }) }, v)
  await pass(6)
  await hide(true)
  await pass(20)
  await hide(false)
  await pass(6)
  await expect(status(page)).toHaveText('Downloaded, reading it')
  await pass(12)
  await expect(status(page)).toContainText('the storage does not list it')
})

test("S4: the mock's refusal has the API's sentence and is for that node alone; the task has the file name as its ID", async ({ page }) => {
  await mock(page, 'task_ms=5000')
  const send = (node) => post(page, `/nodes/${node}/storage/local/appliances`, { template: ALPINE })
  const first = await send('node1')
  expect(first.body.upid.split(':').slice(5, 7)).toEqual(['download', ALPINE])
  expect(await send('node1')).toEqual({ status: 409, body: { error: 'busy', detail: BUSY } })
  expect((await send('node2')).status).toBe(202)
})
for (const scheme of ['light', 'dark']) {
  test(`no accessibility violations, no sideways scroll (${scheme})`, async ({ page }) => {
    await setTheme(page, scheme)
    await open(page)
    await T(page, 'ct-password').fill('short')
    const check = async () => {
      expect((await new AxeBuilder({ page }).analyze()).violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([])
      expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(0)
    }
    await check()
    await T(page, 'ct-password').fill(SECRET)
    await ready(page)
    await T(page, 'ct-templates-download').click()
    await expect(T(page, 'appliance')).toHaveCount(9)
    await check()
    for (const width of [768, 390]) { await page.setViewportSize({ width, height: 900 }); await check() }
  })
}
