import { spawn } from 'node:child_process';
import { beforeAll, describe, expect, it } from 'vitest';
import { bundleCli } from './bundle';

let entry = '';
beforeAll(async () => { entry = (await bundleCli()).entry; }, 60_000);

/** Runs the bundle with stdout's reader closed at once, as `| head -0` would. */
function runWithClosedReader(args: string[]): Promise<{ code: number | null; stderr: string }> {
  return new Promise((done) => {
    const child = spawn(process.execPath, [entry, ...args], { stdio: ['ignore', 'pipe', 'pipe'] });
    child.stdout.destroy();
    let stderr = '';
    child.stderr.on('data', (d: Buffer) => { stderr += d.toString(); });
    child.on('close', (code) => done({ code, stderr }));
  });
}

describe('a reader that closes the pipe early', () => {
  it('keeps the deny exit code and does not crash', async () => {
    const r = await runWithClosedReader(['check', 'pm2 kill']);
    expect(r.code).toBe(2);
    expect(r.stderr).not.toMatch(/EPIPE/);
  });

  it('keeps the allow exit code', async () => {
    const r = await runWithClosedReader(['check', 'ls -la']);
    expect(r.code).toBe(0);
    expect(r.stderr).not.toMatch(/EPIPE/);
  });
});
