import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '../house.css'
import UploadPage from './UploadPage'
import { inApp } from '../world/inapp'
import InAppGame from '../world/InAppGame'

// An old invite link (<box>/#/remote/<id>/<sealed>) opens the invite page,
// which offers to open it in the app; the id stays after the #.
if (window.location.hash.startsWith('#/remote/')) {
  window.location.replace('/join' + window.location.hash)
} else if (inApp()) {
  // Inside the iPhone app, the front page is Block Builder alone: the app
  // gives it tickets signed with the member's key (world/inapp.ts).
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <InAppGame />
    </StrictMode>,
  )
} else {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <UploadPage />
    </StrictMode>,
  )
}
