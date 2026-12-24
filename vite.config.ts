import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

// Content Security Policy (threat A3/A5). Applied to production builds only,
// because Vite's dev server injects inline scripts for hot reload.
// 'wasm-unsafe-eval' is required to run the Argon2 WebAssembly module.
const CSP = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "style-src 'self'",
  "img-src 'self' data:",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

const cspPlugin = () => ({
  name: 'strongbox-csp',
  apply: 'build' as const,
  transformIndexHtml() {
    return [
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: CSP },
        injectTo: 'head-prepend' as const,
      },
    ];
  },
});

export default defineConfig({
  plugins: [react(), cspPlugin()],
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
    testTimeout: 30_000,
  },
});
