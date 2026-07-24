import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'

// The panel is served by the agent's control server under a random URL-path
// token prefix (http://127.0.0.1:<port>/<token>/). Building with base "./" makes
// every asset reference relative to index.html, so the bundle resolves correctly
// no matter what prefix it is mounted under. The build lands in web/dist, which
// the Go control server embeds via //go:embed.
export default defineConfig({
  plugins: [react()],
  base: './',
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts', 'src/**/*.test.tsx'],
  },
})
