import { resolve } from 'node:path';
import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv, type Plugin } from 'vite';

// Build-only: the dev server needs inline scripts for hot reload. A meta CSP
// works on any host; frame-ancestors needs a response header (see vercel.json).
function contentSecurityPolicy(backendUrl: string): Plugin {
  const policy = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    `connect-src 'self' ${new URL(backendUrl).origin}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
  ].join('; ');
  return {
    name: 'demo-csp',
    apply: 'build',
    transformIndexHtml: () => [
      {
        tag: 'meta',
        attrs: { 'http-equiv': 'Content-Security-Policy', content: policy },
        injectTo: 'head-prepend',
      },
    ],
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, __dirname);
  return {
    plugins: [react(), contentSecurityPolicy(env.VITE_BACKEND_URL ?? 'http://localhost:8787')],
    resolve: {
      alias: {
        '@': resolve(__dirname, '../../packages/sdk/src'),
      },
    },
    server: { port: 5173, strictPort: true },
  };
});
