import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import dts from 'vite-plugin-dts';
import { defineConfig } from 'vitest/config';

const __dirname = fileURLToPath(new URL('.', import.meta.url));

// @ignoti/shared is private, so it is bundled into the JS and the types.
export default defineConfig({
  build: {
    target: 'node24',
    minify: false,
    lib: {
      entry: resolve(__dirname, 'src/index.ts'),
      formats: ['es'],
      fileName: 'index',
    },
  },
  plugins: [dts({ rollupTypes: true, bundledPackages: ['@ignoti/shared'] })],
});
