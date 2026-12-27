// SPDX-License-Identifier: AGPL-3.0-or-later
// SSH keys for cloud-init: tick saved ones (stored per person in the API's state volume), paste more, save a pasted
// one for next time. Public keys only; Overvisor never sets a cloud-init password. `hint`: another line under the field (a new
// container has a password field, LXC-01).
import { KeyRound, Save, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { ops } from '../../data'
import { sshKeyProblem } from '../../lib/prov'
import { toast } from '../../lib/toasts'
import { btnNeutral, focusRing, input, muted } from '../ui'
import { pastedKeys } from '../../lib/deployForm'

/** `onSaved` (the new key) and `onForgot` (its id) also read the list again; `readError`: the list could not be read. */
export default function SshKeys({ saved, readError = null, chosen, onChoose, pasted, onPaste, error, onSaved, onForgot, hint = 'Public keys only (the .pub file). Overvisor sets SSH keys, never a password: there is no password field on purpose.' }) {
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const lines = pastedKeys(pasted)
  const one = lines.length === 1 && !sshKeyProblem(lines[0]) ? lines[0] : null
  const save = async () => {
    setBusy(true)
    try {
      const e = await ops.addSshKey({ label: label.trim() || one.split(/\s+/)[2] || 'key', sshkey: one })
      toast({ tone: 'ok', title: `Saved key ${e.label}`, body: e.sha256 })
      onChoose([...chosen, e.id])
      onPaste('')
      setLabel('')
      onSaved(e)
    } catch (err) {
      toast({ tone: 'error', title: 'The key was not saved', body: String(err.message ?? err) })
    } finally { setBusy(false) }
  }
  const remove = async (k) => {
    try { await ops.deleteSshKey(k.id); onChoose(chosen.filter((x) => x !== k.id)); onForgot(k.id) } catch (err) {
      toast({ tone: 'error', title: 'The key was not removed', body: String(err.message ?? err) })
    }
  }
  return (
    <div className="space-y-3" data-testid="ssh-keys">
      {saved?.length > 0 && (
        <fieldset className="space-y-1.5">
          <legend className="text-sm font-medium">Your saved keys</legend>
          {saved.map((k) => (
            <div key={k.id} className="flex items-center gap-2 text-sm">
              <label className="flex min-w-0 flex-1 items-start gap-2">
                <input type="checkbox" className="mt-0.5 h-4 w-4" checked={!k.problem && chosen.includes(k.id)} disabled={!!k.problem} data-testid="saved-key"
                  onChange={(e) => onChoose(e.target.checked ? [...chosen, k.id] : chosen.filter((x) => x !== k.id))} />
                <span className="min-w-0"><span className="font-medium">{k.label}</span> <span className={`text-xs ${muted}`}>{k.type}</span>
                  <span className={`block truncate font-mono text-xs ${muted}`}>{k.sha256}</span>
                  {k.problem && <span className="block text-xs text-rose-800 dark:text-rose-300" data-testid="saved-key-problem">{k.problem}</span>}</span>
              </label>
              <button type="button" onClick={() => remove(k)} aria-label={`Forget the key ${k.label}`} className={`rounded p-1 hover:bg-slate-100 dark:hover:bg-white/10 ${focusRing}`}><Trash2 aria-hidden="true" className="h-4 w-4" /></button>
            </div>
          ))}
        </fieldset>
      )}
      {readError && <p role="alert" className="text-xs text-rose-800 dark:text-rose-300" data-testid="saved-keys-error">Your saved keys could not be read{saved ? ' again; this list may be out of date' : ''}: {String(readError.message ?? readError)}.</p>}
      <div className="space-y-1">
        <label htmlFor="dep-keys" className="block text-sm font-medium">{saved?.length ? 'More keys' : 'SSH public keys'}</label>
        <textarea id="dep-keys" value={pasted} onChange={(e) => onPaste(e.target.value)} rows={3} spellCheck={false} placeholder="ssh-ed25519 AAAA… you@laptop (one per line)"
          aria-describedby="dep-keys-hint" aria-invalid={error ? true : undefined} className={`w-full font-mono text-xs ${input}`} data-testid="ssh-paste" />
        {error ? <p className="text-xs text-rose-800 dark:text-rose-300">{error}</p>
          : <p id="dep-keys-hint" className={`text-xs ${muted}`}>{hint}</p>}
      </div>
      {one && (
        <div className="flex flex-wrap items-center gap-2">
          <KeyRound aria-hidden="true" className={`h-4 w-4 ${muted}`} />
          <input value={label} onChange={(e) => setLabel(e.target.value)} maxLength={60} placeholder="Label (e.g. laptop)" aria-label="Label for the saved key" className={`w-48 ${input}`} />
          <button type="button" className={btnNeutral} onClick={save} disabled={busy} data-testid="ssh-save"><Save aria-hidden="true" className="h-4 w-4" />Save this key for next time</button>
        </div>
      )}
    </div>
  )
}
