import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import './index.css'
import './house.css'
import App from './App.tsx'

// The test UI is drawn for a light page; the rooms' stylesheet follows it.
document.documentElement.dataset.theme = 'light'

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
