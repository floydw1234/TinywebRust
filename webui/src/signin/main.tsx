import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '../house.css'
import UploadPage from './UploadPage'

// An old invite link (<box>/#/remote/<id>/<sealed>) opens the invite page,
// which offers to open it in the app; the id stays after the #.
if (window.location.hash.startsWith('#/remote/')) {
  window.location.replace('/join' + window.location.hash)
} else {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <UploadPage />
    </StrictMode>,
  )
}
