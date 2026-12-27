/**
 * The front page inside the iPhone app: Block Builder alone, with tickets
 * from the app (inapp.ts). The game's code loads only here.
 */
import { Suspense, lazy } from 'react'
import { closeInApp } from './inapp'

const World = lazy(() => import('./world'))

export default function InAppGame() {
  return (
    <Suspense fallback={<p className="world-loading">Opening Block Builder…</p>}>
      <World inApp onLeave={closeInApp} />
    </Suspense>
  )
}
