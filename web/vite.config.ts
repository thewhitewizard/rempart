import vue from '@vitejs/plugin-vue'
import tailwindcss from '@tailwindcss/vite'
import { defineConfig } from 'vite'

// The Go server embeds the build output (server/ui/dist).
export default defineConfig({
  plugins: [vue(), tailwindcss()],
  build: {
    outDir: '../server/ui/dist',
    emptyOutDir: true, // web/public/.gitkeep is copied back, so go:embed always finds a file
    sourcemap: false,
  },
  server: {
    port: 5173,
    // Dev only: present the request as same-origin to the Go server's CSRF check.
    proxy: {
      '/api': { target: 'http://127.0.0.1:3901', changeOrigin: true, headers: { origin: 'http://127.0.0.1:3901' } },
    },
  },
})
