// SPDX-License-Identifier: AGPL-3.0-or-later
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react'
import { Link } from '../lib/router'
import { dismiss, useToasts } from '../lib/toasts'
import { focusRing } from './ui'

const TONE = {
  ok: { icon: CheckCircle2, cls: 'ring-emerald-300 dark:ring-emerald-400/30', ic: 'text-emerald-700 dark:text-emerald-300' },
  warn: { icon: AlertTriangle, cls: 'ring-amber-300 dark:ring-amber-400/30', ic: 'text-amber-700 dark:text-amber-300' },
  error: { icon: XCircle, cls: 'ring-rose-300 dark:ring-rose-400/30', ic: 'text-rose-700 dark:text-rose-300' },
  info: { icon: Info, cls: 'ring-slate-300 dark:ring-white/15', ic: 'text-cobalt dark:text-cobalt-pale' },
}

/** Bottom-right notices. Successes are polite (role=status); failures interrupt (role=alert). */
export default function Toasts() {
  const list = useToasts()
  return (
    <div className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2" data-testid="toasts">
      {list.map((t) => {
        const tone = TONE[t.tone] ?? TONE.info
        const Icon = tone.icon
        return (
          <div key={t.id} role={t.tone === 'error' ? 'alert' : 'status'} data-testid="toast" data-tone={t.tone}
            className={`pointer-events-auto flex items-start gap-3 rounded-xl bg-white p-3 text-sm shadow-lg ring-1 dark:bg-surface ${tone.cls}`}>
            <Icon aria-hidden="true" className={`mt-0.5 h-5 w-5 shrink-0 ${tone.ic}`} />
            <div className="min-w-0 flex-1">
              <p className="font-semibold">{t.title}</p>
              {t.body && <p className="mt-0.5 whitespace-pre-line break-words text-slate-600 dark:text-slate-400">{t.body}</p>}
              {t.job && <Link to={`/jobs/${t.job}`} onClick={() => dismiss(t.id)} className={`mt-1 inline-block font-medium text-cobalt underline underline-offset-2 dark:text-cobalt-pale ${focusRing}`}>Open the progress page</Link>}
            </div>
            <button type="button" onClick={() => dismiss(t.id)} aria-label="Dismiss" className={`rounded p-0.5 hover:bg-slate-100 dark:hover:bg-white/10 ${focusRing}`}>
              <X aria-hidden="true" className="h-4 w-4" />
            </button>
          </div>
        )
      })}
    </div>
  )
}
