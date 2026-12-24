// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// UI-02: the one menu component (WAI-ARIA menu button: arrows, Home/End, typeahead, Esc; disabled items keep their
// reason), the side panel (open, Esc/outside click close, the unsaved-changes question, focus back to the opener),
// and deep links (?panel=… opens it; Back closes it).
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h, useState } from 'react'
import { MemoryRouter, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { usePanelRoute } from '../lib/usePanelRoute'
import Menu, { flatItems, typeahead } from './Menu'
import SidePanel from './SidePanel'

beforeAll(() => {
  HTMLDialogElement.prototype.showModal ??= function showModal() { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close ??= function close() { this.removeAttribute('open') }
})
afterEach(cleanup)

const entries = (on) => [
  { id: 'start', label: 'Start', onSelect: () => on('start'), reason: 'Already running' },
  { id: 'shutdown', label: 'Shut down', onSelect: () => on('shutdown') },
  { id: 'reboot', label: 'Reboot', onSelect: () => on('reboot') },
  { separator: true },
  { group: 'Hard', items: [{ id: 'stop', label: 'Stop (hard)', danger: true, onSelect: () => on('stop') }, { id: 'reset', label: 'Reset (hard)', danger: true, onSelect: () => on('reset') }] },
]
const items = () => screen.getAllByRole('menuitem')
// The menu moves focus in on the next animation frame, after it is placed.
const frame = () => act(async () => { await new Promise((r) => setTimeout(r, 30)) })
const focused = () => { const a = document.activeElement; const l = a?.getAttribute('aria-labelledby'); return l ? document.getElementById(l.split(' ')[0])?.textContent : a?.textContent }

describe('Menu (WAI-ARIA menu button)', () => {
  const setup = () => {
    const on = vi.fn()
    render(h(Menu, { label: 'Power', entries: entries(on), testid: 'm' }))
    const button = screen.getByTestId('m')
    return { on, button }
  }

  it('the button says it opens a menu; Enter opens it with focus on the first item; aria-expanded follows', async () => {
    const { button } = setup()
    expect(button.getAttribute('aria-haspopup')).toBe('menu')
    expect(button.getAttribute('aria-expanded')).toBe('false')
    await act(async () => { fireEvent.keyDown(button, { key: 'Enter' }) })
    await frame()
    expect(button.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByRole('menu')).toBeTruthy()
    // the names (a disabled item's reason is its description, on a second line: "Start" / "Already running")
    expect(items().map((i) => document.getElementById(i.getAttribute('aria-labelledby')).textContent)).toEqual(['Start', 'Shut down', 'Reboot', 'Stop (hard)', 'Reset (hard)'])
    // APG: a disabled item stays focusable (that is how a keyboard user reaches its reason); it cannot be activated.
    expect(focused()).toBe('Start')
  })

  it('an item that gains or loses its reason while the menu is open keeps focus (it is not remounted)', async () => {
    let setReason
    function Host() {
      const [reason, set] = useState('The VM configuration could not be read')
      setReason = set
      return h(Menu, { label: 'Edit Settings', testid: 'e', entries: [{ id: 'cpu', label: 'Processor', reason }, { id: 'memory', label: 'Memory' }] })
    }
    render(h(Host))
    await act(async () => { fireEvent.keyDown(screen.getByTestId('e'), { key: 'Enter' }) })
    await frame()
    const first = items()[0]
    expect(document.activeElement).toBe(first)
    await act(async () => { setReason(null) })  // the config arrived
    expect(items()[0]).toBe(first)
    expect(document.activeElement).toBe(first)
    expect(first.getAttribute('aria-disabled')).toBeNull()
    await act(async () => { setReason('Needs overvisor-admins') })
    expect(document.activeElement).toBe(first)
  })

  it('ArrowDown/ArrowUp move and wrap; Home/End jump; disabled items are reachable', async () => {
    const { button } = setup()
    await act(async () => { fireEvent.keyDown(button, { key: 'ArrowDown' }) })
    await frame()
    const menu = screen.getByRole('menu')
    fireEvent.keyDown(menu, { key: 'ArrowDown' })
    expect(focused()).toBe('Shut down')
    fireEvent.keyDown(menu, { key: 'ArrowDown' })
    expect(focused()).toBe('Reboot')
    fireEvent.keyDown(menu, { key: 'End' })
    expect(focused()).toBe('Reset (hard)')
    fireEvent.keyDown(menu, { key: 'ArrowDown' })
    expect(focused()).toBe('Start')
    fireEvent.keyDown(menu, { key: 'ArrowUp' })
    expect(focused()).toBe('Reset (hard)')
    fireEvent.keyDown(menu, { key: 'Home' })
    expect(focused()).toBe('Start')
  })

  it('ArrowUp on the button opens on the last item', async () => {
    const { button } = setup()
    await act(async () => { fireEvent.keyDown(button, { key: 'ArrowUp' }) })
    await frame()
    expect(focused()).toBe('Reset (hard)')
  })

  it('typeahead: "r" goes to Reboot, then Reset; "st" to Stop (hard)', async () => {
    const { button } = setup()
    await act(async () => { fireEvent.keyDown(button, { key: 'Enter' }) })
    await frame()
    const menu = screen.getByRole('menu')
    fireEvent.keyDown(menu, { key: 'r' })
    expect(focused()).toBe('Reboot')
    expect(typeahead(flatItems(entries(() => {})), 2, 'r')).toBe(4)
    expect(typeahead(flatItems(entries(() => {})), 0, 'st')).toBe(3)
    expect(typeahead(flatItems(entries(() => {})), 0, 'zz')).toBe(-1)
  })

  it('Esc closes and returns focus to the button; nothing runs', async () => {
    const { on, button } = setup()
    await act(async () => { fireEvent.keyDown(button, { key: 'Enter' }) })
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Escape' })
    expect(screen.queryByRole('menu')).toBeNull()
    expect(document.activeElement).toBe(button)
    expect(on).not.toHaveBeenCalled()
  })

  it('Enter runs the item and closes; a disabled item stays, says why, and does nothing', async () => {
    const { on, button } = setup()
    await act(async () => { fireEvent.keyDown(button, { key: 'Enter' }) })
    await frame()
    const start = items()[0]
    expect(start.getAttribute('aria-disabled')).toBe('true')
    fireEvent.click(start)
    expect(on).not.toHaveBeenCalled()
    expect(screen.getByRole('menu')).toBeTruthy()
    fireEvent.mouseEnter(start)
    fireEvent.focus(start)
    // Decided 20:55: no pop-up; the reason is a second line under the label, and the item's description
    await new Promise((r) => setTimeout(r, 400))
    expect(screen.queryByRole('tooltip')).toBeNull()
    const why = start.querySelector('[data-testid=menu-item-reason]')
    expect(why.textContent).toBe('Already running')
    expect(start.getAttribute('aria-describedby').split(' ')).toContain(why.id)
    // the name stays the label
    expect(document.getElementById(start.getAttribute('aria-labelledby')).textContent).toBe('Start')
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'End' })
    fireEvent.keyDown(screen.getByRole('menu'), { key: 'Enter' })
    expect(on).toHaveBeenCalledWith('reset')
    expect(screen.queryByRole('menu')).toBeNull()
    expect(document.activeElement).toBe(button)
  })

  it('a group is labelled; separators are separators', async () => {
    const { button } = setup()
    await act(async () => { fireEvent.click(button) })
    expect(screen.getByRole('group', { name: 'Hard' })).toBeTruthy()
    expect(screen.getAllByRole('separator').length).toBeGreaterThan(0)
  })
})

describe('SidePanel: open, close, unsaved changes, focus', () => {
  function Harness({ onClose }) {
    const [open, setOpen] = useState(false)
    return h('div', null,
      h('button', { type: 'button', 'data-testid': 'opener', onClick: () => setOpen(true) }, 'Edit Settings'),
      h(SidePanel, { open, title: 'Processor · erp1', onClose: () => { setOpen(false); onClose() } },
        h('label', null, 'Cores', h('input', { 'data-testid': 'cores', defaultValue: '2' }))))
  }
  const openIt = async () => {
    const onClose = vi.fn()
    render(h(Harness, { onClose }))
    const opener = screen.getByTestId('opener')
    opener.focus()
    await act(async () => { fireEvent.click(opener) })
    await act(async () => { await new Promise((r) => setTimeout(r, 60)) })
    return { onClose, opener }
  }

  it('opens with the title, focus in the first field; Esc closes it and focus goes back to the opener', async () => {
    const { onClose, opener } = await openIt()
    expect(screen.getByTestId('panel-title').textContent).toBe('Processor · erp1')
    expect(document.activeElement).toBe(screen.getByTestId('cores'))
    await act(async () => { fireEvent(screen.getByTestId('side-panel'), new Event('cancel', { cancelable: true })) })
    expect(onClose).toHaveBeenCalledTimes(1)
    await act(async () => { await new Promise((r) => setTimeout(r, 30)) })
    expect(document.activeElement).toBe(opener)
  })

  it('a click outside (on the backdrop) closes it', async () => {
    const { onClose } = await openIt()
    const dlg = screen.getByTestId('side-panel')
    await act(async () => { fireEvent.mouseDown(dlg, { target: dlg }); fireEvent.click(dlg, { target: dlg }) })
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('with unsaved changes, Esc and the close button ask first; Keep editing keeps it, Discard closes', async () => {
    const { onClose } = await openIt()
    fireEvent.input(screen.getByTestId('cores'), { target: { value: '4' } })
    await act(async () => { fireEvent(screen.getByTestId('side-panel'), new Event('cancel', { cancelable: true })) })
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByTestId('panel-discard')).toBeTruthy()
    await act(async () => { fireEvent.click(screen.getByTestId('panel-keep')) })
    expect(screen.queryByTestId('panel-discard')).toBeNull()
    expect(onClose).not.toHaveBeenCalled()
    await act(async () => { fireEvent.click(screen.getByTestId('panel-close')) })
    expect(screen.getByTestId('panel-discard')).toBeTruthy()
    await act(async () => { fireEvent.click(screen.getByTestId('panel-discard-yes')) })
    expect(onClose).toHaveBeenCalledTimes(1)
  })
})

describe('deep links: ?panel= opens the panel, Back closes it', () => {
  let nav
  let loc
  function Page() {
    const route = usePanelRoute()
    nav = useNavigate()
    loc = useLocation()
    return h('div', null,
      h('span', { 'data-testid': 'panel' }, route.panel ?? 'none'),
      h('span', { 'data-testid': 'snap' }, route.snap ?? ''),
      h('button', { type: 'button', 'data-testid': 'open-cpu', onClick: () => route.open('cpu') }),
      h('button', { type: 'button', 'data-testid': 'open-add', onClick: () => route.open('add-disk') }),
      h('button', { type: 'button', 'data-testid': 'close', onClick: () => route.close() }))
  }
  const at = (url) => render(h(MemoryRouter, { initialEntries: url }, h(Routes, null, h(Route, { path: '/guests/:vmid/:tab?', element: h(Page) }))))
  const panel = () => screen.getByTestId('panel').textContent

  it('a deep link opens that panel; an unknown one opens nothing', () => {
    at(['/guests/210?panel=cpu'])
    expect(panel()).toBe('cpu')
    cleanup()
    at(['/guests/231?panel=add-disk'])
    expect(panel()).toBe('add-disk')
    cleanup()
    at(['/guests/210/snapshots?panel=rollback&snap=pre-upgrade'])
    expect(panel()).toBe('rollback')
    expect(screen.getByTestId('snap').textContent).toBe('pre-upgrade')
    cleanup()
    at(['/guests/210?panel=nonsense'])
    expect(panel()).toBe('none')
  })

  it('opening pushes history: Back closes the panel and leaves the tab where it was', async () => {
    at(['/guests/210/hardware'])
    await act(async () => { fireEvent.click(screen.getByTestId('open-cpu')) })
    expect(panel()).toBe('cpu')
    expect(loc.pathname).toBe('/guests/210/hardware')
    await act(async () => { nav(-1) })
    expect(panel()).toBe('none')
    expect(loc.pathname).toBe('/guests/210/hardware')
  })

  it('closing a panel opened from the page goes back; closing a deep-linked one replaces the URL', async () => {
    at(['/guests/210', '/guests/210?panel=cpu'])
    expect(panel()).toBe('cpu')
    await act(async () => { fireEvent.click(screen.getByTestId('close')) })
    expect(panel()).toBe('none')
    expect(loc.search).toBe('')
    // the history entry before the deep link is still there (replace, not push)
    await act(async () => { nav(-1) })
    expect(loc.pathname).toBe('/guests/210')
  })

  it('panel to panel: closing returns to the page in one step', async () => {
    at(['/guests/210'])
    await act(async () => { fireEvent.click(screen.getByTestId('open-cpu')) })
    await act(async () => { fireEvent.click(screen.getByTestId('open-add')) })
    expect(panel()).toBe('add-disk')
    await act(async () => { fireEvent.click(screen.getByTestId('close')) })
    expect(panel()).toBe('none')
  })
})
