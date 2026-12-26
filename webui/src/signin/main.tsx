import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import '../house.css'
import UploadPage from './UploadPage'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <UploadPage />
  </StrictMode>,
)
