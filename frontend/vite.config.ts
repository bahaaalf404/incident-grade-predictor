import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// During development the pages run on http://localhost:5173 and
// every /api request is passed on to the API on port 8000.
export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8000',
    },
  },
});
