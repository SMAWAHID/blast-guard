import { mkdirSync, mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

/**
 * The CLI bundled the way the release bundles it (scripts/build.mjs), into a temp folder.
 *
 * Tests spawn this rather than the TypeScript: what an agent runs is a bundle started by `node`, read
 * from stdin, answering on stdout, and a hook that works when imported into vitest but not when
 * spawned is exactly the failure these tests exist to catch.
 */
const here = dirname(fileURLToPath(import.meta.url));
const src = resolve(here, '..', 'src');

export async function bundleCli(): Promise<{ dir: string; entry: string }> {
  const dir = mkdtempSync(join(tmpdir(), 'blast-guard-bundle-'));
  mkdirSync(join(dir, 'bin'));
  const entry = join(dir, 'bin', 'blast-guard.mjs');
  await build({
    entryPoints: [join(src, 'cli.ts')], outfile: entry,
    bundle: true, platform: 'node', target: 'node20', format: 'esm', logLevel: 'warning',
  });
  return { dir, entry };
}
