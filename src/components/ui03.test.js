// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-03: a disabled action says why inline (visible, linked with aria-describedby, never only in a tooltip); a click on
// a blocked button does not run it and can move focus to the first problem; Planning… spins; a refused plan shows the
// API's message. Plus the Windows 11 template someone tried (ostype win11, an ISO, as template, VM ID 903) is a valid
// form whose body the API takes.
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, describe, expect, it, vi } from 'vitest'

const session = vi.hoisted(() => ({ me: { user: 'm@example.invalid', roles: ['admin'], writes: true } }))
vi.mock('../lib/session', async (orig) => ({ ...(await orig()), useMe: () => ({ me: session.me, error: null }) }))

const { GatedButton, ReasonButton, SubmitButton, focusFirstProblem } = await import('./Gated')
const { planBlock } = await import('./prov/Form')
const { initialForm, toCreateBody, withOstype } = await import('../lib/newVm')

afterEach(() => { cleanup(); session.me = { user: 'm@example.invalid', roles: ['admin'], writes: true } })

const reasonOf = (button) => {
  const ids = (button.getAttribute('aria-describedby') ?? '').split(' ').filter(Boolean)
  return ids.map((id) => document.getElementById(id)?.textContent ?? '').join(' ')
}

describe('GatedButton: the reason is inline', () => {
  it('enabled: no reason, the click runs', () => {
    const onClick = vi.fn()
    render(h(GatedButton, { testid: 'go', label: 'Go', onClick }, 'Go'))
    const b = screen.getByTestId('go')
    expect(b.getAttribute('aria-disabled')).toBeNull()
    expect(screen.queryByTestId('go-reason')).toBeNull()
    fireEvent.click(b)
    expect(onClick).toHaveBeenCalledTimes(1)
  })

  it('with a reason: aria-disabled, the reason is visible text next to it and its description; the click does not run', () => {
    const onClick = vi.fn()
    const onBlockedClick = vi.fn()
    render(h(GatedButton, { testid: 'go', label: 'Create VM', reason: 'Fix the fields listed above', onClick, onBlockedClick }, 'Create VM'))
    const b = screen.getByTestId('go')
    expect(b.getAttribute('aria-disabled')).toBe('true')
    const why = screen.getByTestId('go-reason')
    expect(why.textContent).toBe('Fix the fields listed above')
    // shown in the page, not in a role=tooltip popup, and right after the button
    expect(why.closest('[role=tooltip]')).toBeNull()
    expect(b.parentElement.contains(why) || b.parentElement.parentElement.contains(why)).toBe(true)
    expect(reasonOf(b)).toContain('Fix the fields listed above')
    fireEvent.click(b)
    expect(onClick).not.toHaveBeenCalled()
    expect(onBlockedClick).toHaveBeenCalledTimes(1)
    // no tooltip carries the reason: hovering or focusing shows none with it
    fireEvent.focus(b)
    for (const t of document.querySelectorAll('[role=tooltip]')) expect(t.textContent).not.toContain('Fix the fields')
  })

  it('a viewer gets the gate reason inline', () => {
    session.me = { user: 'v@example.invalid', roles: ['viewer'], writes: true }
    render(h(GatedButton, { testid: 'go', label: 'Upload', reason: null, onClick: vi.fn() }, 'Upload'))
    expect(screen.getByTestId('go-reason').textContent).toBe('Needs overvisor-admins')
    expect(screen.getByTestId('go').getAttribute('aria-disabled')).toBe('true')
  })

  it('reasonAt: points at a visible note elsewhere instead of repeating it', () => {
    session.me = { user: 'v@example.invalid', roles: ['viewer'], writes: true }
    render(h('div', null, h('p', { id: 'note' }, 'You can look, not change: Needs overvisor-admins.'),
      h(GatedButton, { testid: 'del', label: 'Delete x', reasonAt: 'note', onClick: vi.fn() }, 'x')))
    expect(screen.queryByTestId('del-reason')).toBeNull()
    expect(reasonOf(screen.getByTestId('del'))).toContain('Needs overvisor-admins')
  })

  it('busy: a spinner in the button while planning; the button enables itself when the reason goes', () => {
    const { rerender } = render(h(ReasonButton, { testid: 'c', reason: 'Planning: the API is checking the request.', busy: true, live: true }, 'Create template'))
    const b = screen.getByTestId('c')
    expect(b.getAttribute('aria-busy')).toBe('true')
    expect(b.querySelector('[data-testid=spinner]')).not.toBeNull()
    // UI-03 review F2: the reason is the live region; the button (whose label changes too) is not inside one
    expect(screen.getByTestId('c-reason').parentElement.getAttribute('aria-live')).toBe('polite')
    expect(b.closest('[aria-live]')).toBeNull()
    const region = screen.getByTestId('c-reason').parentElement
    rerender(h(ReasonButton, { testid: 'c', reason: null, busy: false, live: true }, 'Create template'))
    expect(b.getAttribute('aria-disabled')).toBeNull()
    expect(b.querySelector('[data-testid=spinner]')).toBeNull()
    expect(screen.queryByTestId('c-reason')).toBeNull()
    expect(region.isConnected).toBe(true) // the empty live region stays, so the next reason is announced
  })
})

describe('SubmitButton', () => {
  it('blocked: says why, does not submit, calls onBlocked', () => {
    const onSubmit = vi.fn((e) => e.preventDefault())
    const onBlocked = vi.fn()
    render(h('form', { id: 'f', onSubmit }, h(SubmitButton, { form: 'f', testid: 's', reason: 'Nothing changed yet.', onBlocked }, 'Save')))
    const b = screen.getByTestId('s')
    expect(screen.getByTestId('s-reason').textContent).toBe('Nothing changed yet.')
    fireEvent.click(b)
    expect(onSubmit).not.toHaveBeenCalled()
    expect(onBlocked).toHaveBeenCalledTimes(1)
  })
})

describe('focusFirstProblem', () => {
  it('focuses the error field first on the page, else the fallback', () => {
    render(h('form', null,
      h('input', { id: 'vm-id', 'data-testid': 'id' }), h('input', { id: 'vm-name', 'data-testid': 'name' }),
      h('fieldset', { id: 'disk0' }, h('select', { 'data-testid': 'disk-sel' }, h('option', null, 'a'))),
      h('div', { 'data-testid': 'list', tabIndex: -1 }, 'Fix first')))
    // jsdom has no layout: getClientRects is empty, so give every element one
    for (const el of document.querySelectorAll('input, fieldset, select')) el.getClientRects = () => [{}]
    Element.prototype.scrollIntoView = () => {}
    focusFirstProblem({ errors: [{ field: 'vm-name' }, { field: 'vm-id' }], fallback: screen.getByTestId('list') })
    expect(document.activeElement).toBe(screen.getByTestId('id')) // vm-id comes first on the page
    focusFirstProblem({ errors: [{ field: 'disk0' }], fallback: screen.getByTestId('list') })
    expect(document.activeElement).toBe(screen.getByTestId('disk-sel')) // a group: its first control
    focusFirstProblem({ errors: [{ field: 'nowhere' }], fallback: screen.getByTestId('list') })
    expect(document.activeElement).toBe(screen.getByTestId('list'))
  })
})

describe('planBlock: why Create / Deploy waits', () => {
  const none = { plan: null, error: null, busy: false }
  it('errors first, then the refusal, then planning; null with a plan', () => {
    expect(planBlock({ busy: false, busyText: 'x', errors: [{ field: 'vm-name', msg: 'Name: required' }], plan: none })).toMatchObject({ kind: 'errors', tone: 'danger', reason: 'One problem to fix first (listed above): Name: required.' })
    const refused = planBlock({ busy: false, busyText: 'x', errors: [], plan: { plan: null, error: Object.assign(new Error('VM 903 is in use'), { body: { reasons: ['a', 'b'] } }), busy: false } })
    expect(refused.kind).toBe('refused')
    render(h('div', null, refused.reason))
    expect(screen.getByTestId('plan-error').textContent).toContain('The API refused the plan: VM 903 is in use')
    expect(screen.getByTestId('plan-error').textContent).toContain('· b')
    expect(planBlock({ busy: false, busyText: 'x', errors: [], plan: { ...none, busy: true } })).toMatchObject({ kind: 'planning', busy: true })
    // a new edit re-plans after a refusal: Planning again, not the old refusal
    expect(planBlock({ busy: false, busyText: 'x', errors: [], plan: { plan: null, error: new Error('old'), busy: true } })).toMatchObject({ kind: 'planning' })
    expect(planBlock({ busy: false, busyText: 'x', errors: [], plan: { plan: { vmid: 903 }, error: null, busy: false } })).toBeNull()
    expect(planBlock({ busy: true, busyText: 'Creating…', errors: [], plan: { plan: { vmid: 903 }, error: null, busy: false } })).toMatchObject({ reason: 'Creating…', busy: true })
  })
})

describe('Windows 11 template, as it was filled in', () => {
  const storages = [{ storage: 'local-lvm', type: 'lvmthin', thin: true, avail: 500 * 1024 ** 3, total: 900 * 1024 ** 3, active: 1, enabled: 1, nodes: ['node2', 'node4'] }]
  const bridges = [{ iface: 'vmbr0', type: 'bridge' }]
  const ctx = { names: new Set(['shop1']), usedIds: new Set([100, 101]), storages, bridges }
  it('ostype win11, an ISO, as template, VM ID 903: no field errors and the Windows defaults', () => {
    let f = initialForm('template', { storages, bridges })
    f = withOstype({ ...f, name: 'win11-tpl', vmid: '903', iso: 'local:iso/Win11_24H2_English_x64.iso' }, 'win11')
    const { body, errors } = toCreateBody(f, 'template', ctx)
    expect(errors).toEqual([])
    expect(body).toMatchObject({
      vmid: 903, name: 'win11-tpl', ostype: 'win11', iso: 'local:iso/Win11_24H2_English_x64.iso', as_template: true, start_after: false,
      bios: 'ovmf', machine: 'q35', scsihw: 'virtio-scsi-single', memory: 8192,
      efidisk: { storage: 'local-lvm', efitype: '4m', pre_enrolled_keys: true }, tpm: { storage: 'local-lvm', version: 'v2.0' },
    })
    expect(body.disks[0]).toMatchObject({ bus: 'scsi', storage: 'local-lvm', size_gb: 80 })
    expect(body.nets[0]).toMatchObject({ model: 'virtio', bridge: 'vmbr0' })
  })
  it('a name that is not a DNS label (a space, an underscore) is the one field error, named at the field', () => {
    for (const name of ['Windows 11 template', 'win11_tpl']) {
      const f = withOstype({ ...initialForm('template', { storages, bridges }), name, vmid: '903' }, 'win11')
      const { body, errors } = toCreateBody(f, 'template', ctx)
      expect(body).toBeNull()
      expect(errors.map((e) => e.field)).toEqual(['vm-name'])
    }
  })
})

