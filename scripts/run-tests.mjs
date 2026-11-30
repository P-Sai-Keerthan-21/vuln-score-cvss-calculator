import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { build } from 'esbuild';

const testDir = path.resolve('tests');
const outDir = path.resolve('.test-dist');

fs.rmSync(outDir, { recursive: true, force: true });

const entryPoints = fs
  .readdirSync(testDir)
  .filter((f) => f.endsWith('.test.ts'))
  .map((f) => path.join(testDir, f));

await build({
  entryPoints,
  outdir: outDir,
  bundle: true,
  platform: 'node',
  format: 'esm',
  target: 'node20',
  sourcemap: false,
});

const builtTests = fs
  .readdirSync(outDir)
  .filter((f) => f.endsWith('.js'))
  .map((f) => path.join(outDir, f));

const result = spawnSync(process.execPath, ['--test', ...builtTests], {
  stdio: 'inherit',
});

fs.rmSync(outDir, { recursive: true, force: true });
process.exit(result.status ?? 1);
