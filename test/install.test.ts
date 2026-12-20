import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  CLAUDE_MATCHER, guardSettingsPath, hookCommand, installGuard, uninstallGuard,
  withGuardHook, withoutGuardHook, type Place,
} from '../src/install';
import { safeCommandPath, type JsonObject } from '../src/settings-file';
import { bundleCli } from './bundle';

/**
 * Installing into someone's settings must leave everything that was there, there.
 *
 * Every fixture here already holds other hooks, permissions and servers, because an install that
 * only works on an empty file is one that will one day overwrite a real one.
 */

const ENTRY = '/home/dev/.npm-global/lib/node_modules/blast-guard/bin/blast-guard.mjs';

/** A Claude Code settings file somebody actually uses. */
const CLAUDE_SETTINGS: JsonObject = {
  permissions: { allow: ['Bash(npm test)', 'Read(./**)'], deny: ['Read(./.env)'] },
  env: { NODE_ENV: 'development' },
  hooks: {
    PreToolUse: [
      { matcher: 'Bash', hooks: [{ type: 'command', command: '~/.claude/hooks/log-bash.sh' }] },
      { matcher: 'Edit|Write', hooks: [{ type: 'command', command: 'npx prettier --check', timeout: 20 }] },
    ],
    PostToolUse: [{ matcher: 'Write', hooks: [{ type: 'command', command: 'echo written' }] }],
  },
  model: 'opus',
};

const CURSOR_HOOKS: JsonObject = {
  version: 1,
  hooks: {
    beforeShellExecution: [{ command: './scripts/audit-shell.sh' }],
    afterFileEdit: [{ command: 'npx prettier --write' }],
  },
};

describe('the merge itself', () => {
  it('adds one hook beside the others and changes nothing else', () => {
    const command = hookCommand(ENTRY, 'claude');
    const next = withGuardHook(CLAUDE_SETTINGS, 'claude', command);
    const pre = (next['hooks'] as JsonObject)['PreToolUse'] as JsonObject[];
    expect(pre).toHaveLength(3);
    expect(pre.slice(0, 2)).toEqual((CLAUDE_SETTINGS['hooks'] as JsonObject)['PreToolUse']);
    expect(pre[2]).toEqual({ matcher: CLAUDE_MATCHER, hooks: [{ type: 'command', command, timeout: 30 }] });
    expect(next['permissions']).toEqual(CLAUDE_SETTINGS['permissions']);
    expect((next['hooks'] as JsonObject)['PostToolUse']).toEqual((CLAUDE_SETTINGS['hooks'] as JsonObject)['PostToolUse']);
    expect(next['model']).toBe('opus');
    // The input is not mutated.
    expect(((CLAUDE_SETTINGS['hooks'] as JsonObject)['PreToolUse'] as unknown[]).length).toBe(2);
  });

  it('is idempotent, and replaces a stale path instead of adding a second hook', () => {
    const once = withGuardHook(CLAUDE_SETTINGS, 'claude', hookCommand(ENTRY, 'claude'));
    expect(withGuardHook(once, 'claude', hookCommand(ENTRY, 'claude'))).toEqual(once);
    const moved = withGuardHook(once, 'claude', hookCommand('/opt/blast-guard/bin/blast-guard.mjs', 'claude'));
    const pre = (moved['hooks'] as JsonObject)['PreToolUse'] as JsonObject[];
    expect(pre).toHaveLength(3);
    expect(JSON.stringify(pre)).toContain('/opt/blast-guard/bin/blast-guard.mjs');
    expect(JSON.stringify(pre)).not.toContain(ENTRY);
  });

  it('removes only its own hook, and keeps a group it shared with someone else\'s', () => {
    const shared: JsonObject = {
      hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [
        { type: 'command', command: 'their-check.sh' },
        { type: 'command', command: hookCommand(ENTRY, 'claude') },
      ] }] },
    };
    const { data, removed } = withoutGuardHook(shared, 'claude');
    expect(removed).toBe(1);
    expect(data).toEqual({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'their-check.sh' }] }] } });
  });

  it('round-trips to exactly what was there', () => {
    const installed = withGuardHook(CLAUDE_SETTINGS, 'claude', hookCommand(ENTRY, 'claude'));
    expect(withoutGuardHook(installed, 'claude').data).toEqual(CLAUDE_SETTINGS);
    const cursor = withGuardHook(CURSOR_HOOKS, 'cursor', hookCommand(ENTRY, 'cursor'));
    expect((cursor['hooks'] as JsonObject)['beforeShellExecution']).toEqual([{ command: './scripts/audit-shell.sh' }, { command: hookCommand(ENTRY, 'cursor') }]);
    expect(withoutGuardHook(cursor, 'cursor').data).toEqual(CURSOR_HOOKS);
  });

  it('tidies only what its own removal emptied', () => {
    const fresh = withGuardHook({}, 'claude', hookCommand(ENTRY, 'claude'));
    expect(withoutGuardHook(fresh, 'claude').data).toEqual({});
    const emptyButTheirs: JsonObject = { hooks: { PreToolUse: [] } };
    expect(withoutGuardHook(emptyButTheirs, 'claude').data).toEqual(emptyButTheirs);
  });

  it('refuses shapes it does not understand rather than replacing them', () => {
    expect(() => withGuardHook({ hooks: 'nope' }, 'claude', 'x')).toThrow(/not an object/);
    expect(() => withGuardHook({ hooks: { PreToolUse: {} } }, 'claude', 'x')).toThrow(/not a list/);
  });

  it('will not put a path with shell metacharacters into a hook command', () => {
    for (const bad of ['/tmp/a"b/blast-guard.mjs', '/tmp/$(id)/blast-guard.mjs', '/tmp/`id`/blast-guard.mjs', '/tmp/a;b/blast-guard.mjs']) {
      expect(() => safeCommandPath(bad)).toThrow(/cannot safely put/);
    }
    expect(hookCommand('C:\\Users\\Dev\\AppData\\Roaming\\npm\\node_modules\\blast-guard\\bin\\blast-guard.mjs', 'claude'))
      .toBe('node "C:/Users/Dev/AppData/Roaming/npm/node_modules/blast-guard/bin/blast-guard.mjs" hook --claude');
  });
});

describe('on disk', () => {
  let root = '';
  let place: Place;
  beforeEach(() => {
    // realpath: on macOS the temp folder is a symlink (/var -> /private/var), and the installer reports real paths.
    root = realpathSync(mkdtempSync(join(tmpdir(), 'blast-guard-install-')));
    place = { home: join(root, 'home'), cwd: join(root, 'project') };
    mkdirSync(place.home, { recursive: true });
    mkdirSync(place.cwd, { recursive: true });
  });
  afterEach(() => { rmSync(root, { recursive: true, force: true }); });

  const write = (path: string, data: unknown, raw?: string): string => {
    mkdirSync(join(path, '..'), { recursive: true });
    const text = raw ?? `${JSON.stringify(data, null, 2)}\n`;
    writeFileSync(path, text);
    return text;
  };

  it('Claude Code, user scope: installs, keeps a .bak, does nothing on re-run, uninstalls back to the original', () => {
    const path = guardSettingsPath('claude', 'user', place);
    const original = write(path, CLAUDE_SETTINGS);

    const first = installGuard({ agent: 'claude', scope: 'user', place, entry: ENTRY });
    expect(first).toMatchObject({ status: 'installed', backup: `${path}.bak` });
    expect(readFileSync(`${path}.bak`, 'utf8')).toBe(original);
    const installed = JSON.parse(readFileSync(path, 'utf8'));
    expect(installed.permissions).toEqual(CLAUDE_SETTINGS['permissions']);
    expect(JSON.stringify(installed.hooks.PreToolUse)).toContain('log-bash.sh');

    const before = statSync(path).mtimeMs;
    const again = installGuard({ agent: 'claude', scope: 'user', place, entry: ENTRY });
    expect(again.status).toBe('unchanged');
    expect(statSync(path).mtimeMs).toBe(before);
    expect(readFileSync(`${path}.bak`, 'utf8')).toBe(original);

    expect(uninstallGuard({ agent: 'claude', scope: 'user', place }).status).toBe('removed');
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(CLAUDE_SETTINGS);
    expect(uninstallGuard({ agent: 'claude', scope: 'user', place }).status).toBe('absent');
  });

  it('Claude Code, project scope, writes settings.local.json — the per-machine file, not the committed one', () => {
    const committed = join(place.cwd, '.claude', 'settings.json');
    const original = write(committed, { permissions: { allow: ['Bash(npm test)'] } });
    const result = installGuard({ agent: 'claude', scope: 'project', place, entry: ENTRY });
    expect(result.path).toBe(join(place.cwd, '.claude', 'settings.local.json'));
    expect(result.backup).toBeNull();
    expect(readFileSync(committed, 'utf8')).toBe(original);
  });

  it('honours CLAUDE_CONFIG_DIR for the user file', () => {
    const custom = join(root, 'claude-config');
    expect(guardSettingsPath('claude', 'user', { ...place, claudeConfigDir: custom })).toBe(join(custom, 'settings.json'));
  });

  it('Cursor, both scopes, keeps the other hooks', () => {
    for (const scope of ['user', 'project'] as const) {
      const path = guardSettingsPath('cursor', scope, place);
      write(path, CURSOR_HOOKS);
      installGuard({ agent: 'cursor', scope, place, entry: ENTRY });
      const data = JSON.parse(readFileSync(path, 'utf8'));
      expect(data.version).toBe(1);
      expect(data.hooks.afterFileEdit).toEqual([{ command: 'npx prettier --write' }]);
      expect(data.hooks.beforeShellExecution).toHaveLength(2);
      uninstallGuard({ agent: 'cursor', scope, place });
      expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(CURSOR_HOOKS);
    }
  });

  it('will not touch a file that is not valid JSON', () => {
    const path = guardSettingsPath('claude', 'user', place);
    const broken = write(path, null, '{ "permissions": { "allow": [ } ');
    expect(() => installGuard({ agent: 'claude', scope: 'user', place, entry: ENTRY })).toThrow(/not valid JSON/);
    expect(readFileSync(path, 'utf8')).toBe(broken);
    expect(existsSync(`${path}.bak`)).toBe(false);
  });

  it('reads a settings file saved with a byte-order mark', () => {
    const path = guardSettingsPath('claude', 'user', place);
    write(path, null, String.fromCharCode(0xfeff) + JSON.stringify(CLAUDE_SETTINGS));
    expect(installGuard({ agent: 'claude', scope: 'user', place, entry: ENTRY }).status).toBe('installed');
  });
});

describe('install and uninstall through the CLI, with a real home directory', () => {
  let dir = '';
  let entry = '';
  let home = '';
  beforeAll(async () => {
    ({ dir, entry } = await bundleCli());
    home = join(dir, 'home');
    mkdirSync(home);
  });
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it('merges into existing settings for both agents, and takes only itself out again', () => {
    const claudePath = join(home, '.claude', 'settings.json');
    const cursorPath = join(home, '.cursor', 'hooks.json');
    mkdirSync(join(home, '.claude'));
    mkdirSync(join(home, '.cursor'));
    writeFileSync(claudePath, JSON.stringify(CLAUDE_SETTINGS));
    writeFileSync(cursorPath, JSON.stringify(CURSOR_HOOKS));

    // HOME for POSIX, USERPROFILE for Windows: os.homedir() reads whichever applies.
    const env = { ...process.env, HOME: home, USERPROFILE: home, CLAUDE_CONFIG_DIR: '' };
    const install = spawnSync(process.execPath, [entry, 'install', '--claude', '--cursor'], { env, encoding: 'utf8' });
    expect(install.stderr).toBe('');
    expect(install.status).toBe(0);
    expect(install.stdout).toContain('Claude Code: guard installed');
    expect(install.stdout).toContain('Cursor: guard installed');

    const claude = JSON.parse(readFileSync(claudePath, 'utf8'));
    const ours = claude.hooks.PreToolUse.at(-1).hooks[0].command as string;
    expect(ours).toMatch(/^node ".*blast-guard\.mjs" hook --claude$/);

    // The command it wrote is one a shell can run, and it answers.
    const payload = JSON.stringify({ hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'pm2 kill' } });
    const hook = spawnSync(ours, { shell: true, input: payload, encoding: 'utf8' });
    expect(JSON.parse(hook.stdout).hookSpecificOutput.permissionDecision).toBe('deny');

    const again = spawnSync(process.execPath, [entry, 'install', '--claude', '--cursor'], { env, encoding: 'utf8' });
    expect(again.stdout).toContain('already installed');

    const uninstall = spawnSync(process.execPath, [entry, 'uninstall', '--claude', '--cursor'], { env, encoding: 'utf8' });
    expect(uninstall.status).toBe(0);
    expect(JSON.parse(readFileSync(claudePath, 'utf8'))).toEqual(CLAUDE_SETTINGS);
    expect(JSON.parse(readFileSync(cursorPath, 'utf8'))).toEqual(CURSOR_HOOKS);
  });
});
