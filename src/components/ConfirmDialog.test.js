// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// ACT-01: the one confirm dialog. Summary shown; the button stays disabled until the name is typed exactly; an API
// refusal is shown inline and the dialog stays open; success closes it.
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { createElement as h } from 'react'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import ConfirmDialog from './ConfirmDialog'

beforeAll(() => {
  // jsdom has <dialog> but not showModal/close.
  HTMLDialogElement.prototype.showModal ??= function showModal() { this.setAttribute('open', '') }
  HTMLDialogElement.prototype.close ??= function close() { this.removeAttribute('open') }
})
afterEach(cleanup)

const setup = (props = {}) => {
  const onConfirm = props.onConfirm ?? vi.fn().mockResolvedValue({ upid: 'UPID:x', node: 'node4' })
  const onClose = vi.fn()
  render(h(ConfirmDialog, { title: 'Stop (hard): crm1 (VM 214)', summary: h('p', null, 'Cuts power immediately.'), confirmName: 'crm1', confirmLabel: 'Stop (hard)', onConfirm, onClose, ...props }))
  return { onConfirm, onClose, input: screen.queryByTestId('confirm-input'), submit: screen.getByTestId('confirm-submit') }
}

describe('ConfirmDialog', () => {
  it('shows what will happen, and the name to type', () => {
    setup()
    expect(screen.getByText('Cuts power immediately.')).toBeTruthy()
    expect(screen.getByLabelText('Type crm1 to confirm')).toBeTruthy()
  })

  // UI-03: aria-disabled (focusable, clickable) with the reason shown next to it, not a silent native disabled.
  it('keeps the button disabled until the name matches exactly, and says so', async () => {
    const { input, submit, onConfirm } = setup()
    const blocked = () => submit.getAttribute('aria-disabled') === 'true'
    expect(blocked()).toBe(true)
    const why = screen.getByTestId('confirm-submit-reason')
    expect(why.textContent).toBe('Type crm1 above to confirm.')
    expect(submit.getAttribute('aria-describedby')).toBe(why.id)
    for (const wrong of ['portal', 'PORTAL1', 'crm1 ', ' crm1']) {
      fireEvent.change(input, { target: { value: wrong } })
      expect(blocked(), wrong).toBe(true)
    }
    // Enter in the field does nothing while it does not match; a click on the button moves focus to the field.
    fireEvent.submit(input.closest('form'))
    expect(onConfirm).not.toHaveBeenCalled()
    submit.focus()
    fireEvent.click(submit)
    expect(onConfirm).not.toHaveBeenCalled()
    expect(document.activeElement).toBe(input)
    fireEvent.change(input, { target: { value: 'crm1' } })
    expect(blocked()).toBe(false)
    expect(screen.queryByTestId('confirm-submit-reason')).toBeNull()
  })

  it('confirms once and closes on success', async () => {
    const { input, onConfirm, onClose } = setup()
    fireEvent.change(input, { target: { value: 'crm1' } })
    await act(async () => { fireEvent.submit(input.closest('form')) })
    expect(onConfirm).toHaveBeenCalledTimes(1)
    expect(onClose).toHaveBeenCalledTimes(1)
  })

  it('shows the API refusal inline and stays open', async () => {
    const err = new Error("Type the VM's current name (crm1-old) to confirm")
    const { input, onClose } = setup({ onConfirm: vi.fn().mockRejectedValue(err) })
    fireEvent.change(input, { target: { value: 'crm1' } })
    await act(async () => { fireEvent.submit(input.closest('form')) })
    expect(screen.getByRole('alert').textContent).toBe("Type the VM's current name (crm1-old) to confirm")
    expect(onClose).not.toHaveBeenCalled()
    expect(screen.getByTestId('confirm-submit').disabled).toBe(false)
  })

  it('without a name to type, the button is enabled at once', () => {
    const { input, submit } = setup({ confirmName: null })
    expect(input).toBeNull()
    expect(submit.disabled).toBe(false)
  })

  it('a second press while sending is ignored', async () => {
    let resolve
    const onConfirm = vi.fn(() => new Promise((r) => { resolve = r }))
    const { input } = setup({ onConfirm })
    fireEvent.change(input, { target: { value: 'crm1' } })
    const form = input.closest('form')
    await act(async () => { fireEvent.submit(form) })
    expect(screen.getByTestId('confirm-submit').textContent).toBe('Working…')
    await act(async () => { fireEvent.submit(form) })
    expect(onConfirm).toHaveBeenCalledTimes(1)
    await act(async () => { resolve({}) })
  })
})
