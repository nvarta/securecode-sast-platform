import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The dashboard is developed standalone on :5173 and, for production, the API
// serves the built bundle from the same origin (see app.main's static mount).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: process.env.VITE_API_PROXY || 'http://localhost:8000',
        changeOrigin: true,
      },
      '/health': {
        target: process.env.VITE_API_PROXY || 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
})
