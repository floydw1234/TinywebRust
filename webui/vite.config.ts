import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// Dev server for the TinyWebC test UI.
// - Binds 0.0.0.0:5173 so it is reachable over Tailscale at http://100.122.205.122:5173
// - Proxies /api/* to the node on localhost:8000 (path prefix stripped),
//   so browser calls are same-origin and avoid CORS entirely.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '0.0.0.0',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/api/, ''),
      },
    },
  },
})
