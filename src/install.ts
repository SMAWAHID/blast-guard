/**
 * Putting `blast-guard hook` into an agent's settings, and taking them out again.
 *
 * Where each lives, from the vendors' documentation (read 2026-12-01):
 *
 *   Claude Code   user:    ~/.claude/settings.json        (or $CLAUDE_CONFIG_DIR/settings.json)
 *                 project: .claude/settings.local.json
 *   Cursor        user:    ~/.cursor/hooks.json
 *                 project: .cursor/hooks.json
 *
 * Project scope for Claude Code is settings.local.json, not settings.json, on purpose: the hook
 * command names this machine's absolute path to the CLI, and settings.json is the file a team
 * commits — a path that exists on one laptop would be a hook that silently fails on every other.
 * Cursor has only one project file, so `--project` there is for this machine and says so.
 *
 * The command written is `node "<absolute path to bin/blast-guard.mjs>" hook --claude`, not
 * `blast-guard hook`. Hooks run in whatever shell the agent uses (Git Bash on Windows does not
 * always find an npm `.cmd` shim on PATH), and an absolute path to the script works from all of them.
 */

import { homedir } from 'node:os';
import { join } from 'node:path';
import { isJsonObject, loadSettings, safeCommandPath, sameJson, saveSettings, type Json, type JsonObject } from './settings-file';

export type Agent = 'claude' | 'cursor';
export type Scope = 'user' | 'project';

export interface Place {
  home: string;
  cwd: string;
  /** Claude Code's own override for where its user settings live. */
  claudeConfigDir?: string | undefined;
}

export function currentPlace(): Place {
  return { home: homedir(), cwd: process.cwd(), claudeConfigDir: process.env['CLAUDE_CONFIG_DIR'] || undefined };
}

/** Bash and PowerShell are Claude Code's two tools that run a command line. */
export const CLAUDE_MATCHER = 'Bash|PowerShell';

/** How blast-guard recognises its own hook among everyone else's: by what the command does. */
const OUR_HOOK = /blast-guard(\.mjs)?"?\s+hook\b/i;

export function hookCommand(entry: string, agent: Agent): string {
  return `node "${safeCommandPath(entry)}" hook --${agent}`;
}

export function guardSettingsPath(agent: Agent, scope: Scope, place: Place): string {
  if (agent === 'claude') {
    return scope === 'user'
      ? join(place.claudeConfigDir ?? join(place.home, '.claude'), 'settings.json')
      : join(place.cwd, '.claude', 'settings.local.json');
  }
  return scope === 'user' ? join(place.home, '.cursor', 'hooks.json') : join(place.cwd, '.cursor', 'hooks.json');
}

const isOurs = (handler: Json): boolean =>
  isJsonObject(handler) && typeof handler['command'] === 'string' && OUR_HOOK.test(handler['command']);

/** The array of hook groups (Claude) or hook entries (Cursor) for our event, creating it if absent. */
function eventList(data: JsonObject, agent: Agent, create: boolean): Json[] | null {
  const event = agent === 'claude' ? 'PreToolUse' : 'beforeShellExecution';
  if (data['hooks'] === undefined) {
    if (!create) return null;
    data['hooks'] = {};
  }
  const hooks = data['hooks'];
  if (!isJsonObject(hooks)) throw new Error('Its "hooks" is not an object, so blast-guard will not edit it.');
  if (hooks[event] === undefined) {
    if (!create) return null;
    hooks[event] = [];
  }
  const list = hooks[event];
  if (!Array.isArray(list)) throw new Error(`Its "hooks.${event}" is not a list, so blast-guard will not edit it.`);
  return list;
}

/** Remove every hook of ours from `data` (in place). Returns how many were removed. */
function stripOurs(data: JsonObject, agent: Agent): number {
  const list = eventList(data, agent, false);
  if (!list) return 0;
  let removed = 0;
  const event = agent === 'claude' ? 'PreToolUse' : 'beforeShellExecution';

  if (agent === 'cursor') {
    const kept = list.filter((entry) => {
      if (isOurs(entry)) { removed += 1; return false; }
      return true;
    });
    list.splice(0, list.length, ...kept);
  } else {
    const kept: Json[] = [];
    for (const group of list) {
      if (!isJsonObject(group) || !Array.isArray(group['hooks'])) { kept.push(group); continue; }
      const handlers = group['hooks'];
      const others = handlers.filter((h) => !isOurs(h));
      removed += handlers.length - others.length;
      // A group that only ever held our hook goes with it; a group shared with others keeps theirs.
      if (others.length === 0 && handlers.length > 0) continue;
      kept.push(others.length === handlers.length ? group : { ...group, hooks: others });
    }
    list.splice(0, list.length, ...kept);
  }

  // Tidy only what removing ours emptied.
  if (removed > 0) {
    const hooks = data['hooks'] as JsonObject;
    if (list.length === 0) delete hooks[event];
    if (Object.keys(hooks).length === 0) delete data['hooks'];
  }
  return removed;
}

/** `data` with exactly one guard hook of ours, using `command`. Pure. */
export function withGuardHook(input: JsonObject, agent: Agent, command: string): JsonObject {
  const data = structuredClone(input) as JsonObject;
  // Already there, exactly once and exactly right: leave the file alone, wherever in the list it
  // sits. Re-running install must not reorder someone's hooks.
  const existing = eventList(data, agent, false) ?? [];
  const ours = agent === 'cursor'
    ? existing.filter(isOurs).map((h) => ({ handler: h, matcher: CLAUDE_MATCHER }))
    : existing.flatMap((g) => (isJsonObject(g) && Array.isArray(g['hooks']) ? g['hooks'].filter(isOurs).map((h) => ({ handler: h, matcher: g['matcher'] })) : []));
  if (ours.length === 1 && isJsonObject(ours[0]!.handler) && ours[0]!.handler['command'] === command && ours[0]!.matcher === CLAUDE_MATCHER) {
    return data;
  }
  stripOurs(data, agent);
  if (agent === 'cursor' && data['version'] === undefined) data['version'] = 1;
  const list = eventList(data, agent, true)!;
  if (agent === 'claude') {
    // A short timeout: the check takes milliseconds, and a hook that hangs must not hold the agent
    // for Claude Code's ten-minute default. On timeout the command goes to the normal permission flow.
    list.push({ matcher: CLAUDE_MATCHER, hooks: [{ type: 'command', command, timeout: 30 }] });
  } else {
    list.push({ command });
  }
  return data;
}

/** `data` with every guard hook of ours removed. Pure. */
export function withoutGuardHook(input: JsonObject, agent: Agent): { data: JsonObject; removed: number } {
  const data = structuredClone(input) as JsonObject;
  const removed = stripOurs(data, agent);
  return { data, removed };
}

export interface InstallResult {
  path: string;
  status: 'installed' | 'unchanged' | 'removed' | 'absent';
  backup: string | null;
}

export function installGuard(options: { agent: Agent; scope: Scope; place: Place; entry: string }): InstallResult {
  const command = hookCommand(options.entry, options.agent);
  const path = guardSettingsPath(options.agent, options.scope, options.place);
  const loaded = loadSettings(path);
  let next: JsonObject;
  try {
    next = withGuardHook(loaded.data, options.agent, command);
  } catch (err) {
    throw new Error(`${loaded.path}: ${(err as Error).message}`);
  }
  if (loaded.existed && sameJson(next, loaded.data)) return { path: loaded.path, status: 'unchanged', backup: null };
  return { path: loaded.path, status: 'installed', backup: saveSettings(loaded, next) };
}

export function uninstallGuard(options: { agent: Agent; scope: Scope; place: Place }): InstallResult {
  const path = guardSettingsPath(options.agent, options.scope, options.place);
  const loaded = loadSettings(path);
  if (!loaded.existed) return { path: loaded.path, status: 'absent', backup: null };
  let result: { data: JsonObject; removed: number };
  try {
    result = withoutGuardHook(loaded.data, options.agent);
  } catch (err) {
    throw new Error(`${loaded.path}: ${(err as Error).message}`);
  }
  if (result.removed === 0) return { path: loaded.path, status: 'absent', backup: null };
  return { path: loaded.path, status: 'removed', backup: saveSettings(loaded, result.data) };
}
