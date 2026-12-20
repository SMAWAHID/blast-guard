import { build } from 'esbuild';

await build({
  entryPoints: ['src/cli.ts'],
  outfile: 'bin/blast-guard.mjs',
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  banner: { js: '#!/usr/bin/env node' },
  logLevel: 'info',
});
