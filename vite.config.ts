import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const EXTENSIONS = ['.ts', '.tsx', '.js', '.jsx', '.css', '.json'];

function normalizeSlashes(p: string): string {
  return p.replace(/\\/g, '/');
}

function resolveLocalFile(candidate: string): string | null {
  if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
    return normalizeSlashes(candidate);
  }
  for (const ext of EXTENSIONS) {
    if (fs.existsSync(candidate + ext) && fs.statSync(candidate + ext).isFile()) {
      return normalizeSlashes(candidate + ext);
    }
  }
  for (const ext of EXTENSIONS) {
    const idx = path.join(candidate, 'index' + ext);
    if (fs.existsSync(idx) && fs.statSync(idx).isFile()) {
      return normalizeSlashes(idx);
    }
  }
  return null;
}

/**
 * Vite's cleanUrl() strips `#` characters as URL hashes, which breaks relative
 * resolution when the workspace directory path itself contains `#` (e.g. `&.TE3#`).
 */
function hashSafePathPlugin() {
  return {
    name: 'hash-safe-path-resolver',
    enforce: 'pre' as const,
    resolveId(source: string, importer?: string) {
      if (source.startsWith('\0')) return null;
      if (source.startsWith('/src/')) {
        const resolved = resolveLocalFile(path.join(__dirname, source.slice(1)));
        if (resolved) return resolved;
      }
      if (source.startsWith('.')) {
        const cleanImporter = importer ? importer.split('?')[0] : '';
        const baseDir = cleanImporter ? path.dirname(cleanImporter) : __dirname;
        const resolved = resolveLocalFile(path.resolve(baseDir, source));
        if (resolved) return resolved;
      }
      return null;
    },
    load(id: string) {
      if (id.startsWith('\0')) return null;
      const [rawPath, query] = id.split('?');
      if (query && !query.startsWith('v=')) return null;
      const cleanId = path.resolve(rawPath);
      if (
        cleanId.toLowerCase().startsWith(path.resolve(__dirname).toLowerCase()) &&
        fs.existsSync(cleanId) &&
        fs.statSync(cleanId).isFile()
      ) {
        return fs.readFileSync(cleanId, 'utf8');
      }
      return null;
    },
  };
}

function hashSafeClientInjectPlugin(): Plugin {
  let wsToken = '';
  let port = 5173;
  return {
    name: 'hash-safe-client-inject',
    enforce: 'post',
    configResolved(config) {
      wsToken = (config as unknown as { webSocketToken?: string }).webSocketToken ?? '';
      port = config.server?.port ?? 5173;
    },
    transform(code, id) {
      const normalized = normalizeSlashes(id.split('?')[0]);
      if (
        normalized.endsWith('/node_modules/vite/dist/client/env.mjs') &&
        code.includes('__DEFINES__')
      ) {
        return code.replace('__DEFINES__', '{}');
      }
      if (
        normalized.endsWith('/node_modules/vite/dist/client/client.mjs') &&
        code.includes('__HMR_CONFIG_NAME__')
      ) {
        return code
          .replace('__MODE__', JSON.stringify('development'))
          .replace(/__BASE__/g, JSON.stringify('/'))
          .replace('__SERVER_HOST__', JSON.stringify(`localhost:${port}/`))
          .replace('__HMR_PROTOCOL__', 'null')
          .replace('__HMR_HOSTNAME__', 'null')
          .replace('__HMR_PORT__', 'null')
          .replace('__HMR_DIRECT_TARGET__', JSON.stringify(`localhost:${port}/`))
          .replace('__HMR_BASE__', JSON.stringify('/'))
          .replace('__HMR_TIMEOUT__', '30000')
          .replace('__HMR_ENABLE_OVERLAY__', 'true')
          .replace('__HMR_CONFIG_NAME__', JSON.stringify('vite.config.ts'))
          .replace('__WS_TOKEN__', JSON.stringify(wsToken));
      }
      return null;
    },
  };
}

export default defineConfig({
  cacheDir: path.join(os.tmpdir(), 'vulnscore-vite-cache'),
  plugins: [
    hashSafePathPlugin(),
    react({
      exclude: [/node_modules/, /vulnscore-vite-cache/],
    }),
    hashSafeClientInjectPlugin(),
  ],
  optimizeDeps: {
    include: [
      'react',
      'react-dom',
      'react-dom/client',
      'react/jsx-runtime',
      'react/jsx-dev-runtime',
      'lucide-react',
    ],
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
  },
});
